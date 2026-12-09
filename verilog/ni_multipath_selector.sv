// Six stages: geometry, threat filter, first/second/third pick, registered mapping.
// Accepting edge is Cycle 1. Done on Cycle 6 (5 intervals); NI consumes on Cycle 7.
module ni_multipath_selector #(
    parameter NX=2,NY=2,MAX_PATHS=10,N=NX*NY,
    parameter IW=N>1?$clog2(N):1,CW=$clog2(N+1),
    parameter LW=$clog2(2*(NX+NY-2)+1)>0?$clog2(2*(NX+NY-2)+1):1
)(
    input wire clk,reset,start,request_valid,
    input wire [IW-1:0] src,dst,input wire [N-1:0] bad_mask,
    output wire busy,output reg done,adjacent,error,valid1,valid2,fallback,
    output reg [IW-1:0] relay1,relay2,output reg [N-1:0] mask1,mask2,
    output reg [LW-1:0] length1,length2,output reg [CW-1:0] overlap,checked,
    output reg [3:0] count,
    output reg valid3,output reg [IW-1:0] relay3,output reg [N-1:0] mask3,
    output reg [LW-1:0] length3,output reg [CW-1:0] overlap3
);
    localparam K=N-2<MAX_PATHS?N-2:MAX_PATHS,LG=$clog2(N),TREE=1<<LG,SW=CW>LW?CW:LW;
    localparam IDLE=0,FILTER=1,FIRST=2,SECOND=3,THIRD=4,OUTPUT=5;
    reg [2:0] state;
    reg [15:0] rng;
    reg [IW-1:0] cursor;
    reg reverse_scan;
    wire [15:0] shuffled=rng^(16'(src)<<5)^16'(dst);
    wire [IW-1:0] scan_start=IW'(int'(shuffled[15:1])%N);
    reg [IW-1:0] ids[0:N-1];
    reg [N-1:0] masks[0:N-1],legal,forbidden,pool_first,pool_other;
    reg [LW-1:0] lengths[0:N-1];
    reg [CW-1:0] result_checked;
    reg [3:0] result_count;
    reg result_fallback;
    reg [2:0] have;
    reg [IW-1:0] chosen[0:2];
    reg [N-1:0] cmask[0:2];
    reg [LW-1:0] clen[0:2];
    reg [CW-1:0] cov[0:2];
    assign busy=state!=IDLE;
    function automatic integer distance(input integer a,b);
        integer ax,ay,bx,by;
        begin ax=a%NX;ay=a/NX;bx=b%NX;by=b/NX;
            distance=(ax>bx?ax-bx:bx-ax)+(ay>by?ay-by:by-ay);end
    endfunction
    // Unrolled segment membership; no sequential hop traversal.
    function automatic [N-1:0] path_mask(input integer a,r,b);
        integer ax,ay,rx,ry,bx,by,x,y;
        begin ax=a%NX;ay=a/NX;rx=r%NX;ry=r/NX;bx=b%NX;by=b/NX;
            for(integer j=0;j<N;j++) begin x=j%NX;y=j/NX;
                path_mask[j]=(y==ay && x>=(ax<rx?ax:rx) && x<=(ax>rx?ax:rx)) ||
                    (x==rx && y>=(ay<ry?ay:ry) && y<=(ay>ry?ay:ry)) ||
                    (y==ry && x>=(rx<bx?rx:bx) && x<=(rx>bx?rx:bx)) ||
                    (x==bx && y>=(ry<by?ry:by) && y<=(ry>by?ry:by));
            end
        end
    endfunction
    function automatic [CW-1:0] popcount(input [N-1:0] v);
        reg [CW-1:0] sum[1:2*TREE-1];
        begin
            for(integer j=0;j<TREE;j++) sum[TREE+j]=j<N?CW'(v[j]):CW'(0);
            for(integer j=TREE-1;j>0;j--) sum[j]=sum[2*j]+sum[2*j+1];
            popcount=sum[1];
        end
    endfunction
    wire [N-1:0] safe,check_entry,first_safe,first_fallback;
    wire [CW-1:0] ps[0:LG][0:N-1],pl[0:LG][0:N-1];
    wire [CW-1:0] nsafe=ps[LG][N-1];
    genvar i,l;
    generate for(i=0;i<N;i++) begin:lanes
        wire [CW-1:0] before_safe;
        assign safe[i]=legal[i] && ((masks[i]&forbidden)==0);
        assign ps[0][i]=CW'(safe[i]);assign pl[0][i]=CW'(legal[i]);
        if(i==0) assign before_safe=0; else assign before_safe=ps[LG][i-1];
        assign first_safe[i]=safe[i] && ps[LG][i]<=K;
        assign first_fallback[i]=legal[i] && pl[LG][i]<=3;
        assign check_entry[i]=legal[i] && before_safe<K;
        for(l=0;l<LG;l++) begin:prefix
            if(i>=(1<<l)) begin
                assign ps[l+1][i]=ps[l][i]+ps[l][i-(1<<l)];
                assign pl[l+1][i]=pl[l][i]+pl[l][i-(1<<l)];
            end else begin assign ps[l+1][i]=ps[l][i];assign pl[l+1][i]=pl[l][i];end
        end
    end endgenerate
    // One registered geometry lane per scan position; no procedural array loop.
    generate for(i=0;i<N;i++) begin:geometry
        wire [IW-1:0] candidate=IW'(shuffled[0]?(int'(scan_start)+N-i)%N:(int'(scan_start)+i)%N);
        always @(posedge clk) if(!reset && state==IDLE && start) begin
            ids[i]<=candidate;legal[i]<=candidate!=src && candidate!=dst;
            masks[i]<=path_mask(int'(src),int'(candidate),int'(dst));
            lengths[i]<=LW'(distance(int'(src),int'(candidate))+distance(int'(candidate),int'(dst)));
        end
    end endgenerate
    // Balanced comparator and popcount trees; scan order breaks ties.
    wire [N-1:0] refmask=state==THIRD?(cmask[0]|cmask[1]):cmask[0];
    wire tv[1:2*TREE-1];wire [IW-1:0] ti[1:2*TREE-1];wire [SW-1:0] ts[1:2*TREE-1];
    generate for(i=0;i<TREE;i++) begin:leaf
        if(i<N) begin
            assign tv[TREE+i]=state==FIRST?pool_first[i]:pool_other[i] &&
                (!have[0] || ids[i]!=chosen[0]) && (state!=THIRD || !have[1] || ids[i]!=chosen[1]);
            assign ti[TREE+i]=IW'(i);
            assign ts[TREE+i]=state==FIRST?SW'(lengths[i]):SW'(popcount(masks[i]&refmask));
        end else begin assign tv[TREE+i]=0;assign ti[TREE+i]=0;assign ts[TREE+i]=0;end
    end
    for(i=1;i<TREE;i++) begin:cmp
        wire left_wins=tv[2*i] && (!tv[2*i+1] || ts[2*i]<=ts[2*i+1]);
        assign tv[i]=tv[2*i] || tv[2*i+1];
        assign ti[i]=left_wins?ti[2*i]:ti[2*i+1];assign ts[i]=left_wins?ts[2*i]:ts[2*i+1];
    end endgenerate
    wire [IW-1:0] winner=ti[1];
    always @(posedge clk or posedge reset) begin
        if(reset) begin
            state<=IDLE;rng<=16'h1ace;cursor<=0;reverse_scan<=0;
            done<=0;adjacent<=0;error<=0;valid1<=0;valid2<=0;valid3<=0;fallback<=0;
            relay1<=0;relay2<=0;relay3<=0;mask1<=0;mask2<=0;mask3<=0;
            length1<=0;length2<=0;length3<=0;overlap<=0;overlap3<=0;checked<=0;count<=0;
            forbidden<=0;pool_first<=0;pool_other<=0;result_checked<=0;result_count<=0;result_fallback<=0;have<=0;
            for(integer j=0;j<3;j++) begin chosen[j]<=0;cmask[j]<=0;clen[j]<=0;cov[j]<=0;end
        end else begin
            rng<={rng[14:0],rng[15]^rng[13]^rng[12]^rng[10]};
            case(state)
            IDLE:if(start) begin // Cycle 1
                done<=0;adjacent<=0;error<=0;valid1<=0;valid2<=0;valid3<=0;fallback<=0;
                count<=0;checked<=0;overlap<=0;overlap3<=0;have<=0;
                relay1<=0;relay2<=0;relay3<=0;mask1<=0;mask2<=0;mask3<=0;length1<=0;length2<=0;length3<=0;
                forbidden<=bad_mask;cursor<=scan_start;reverse_scan<=shuffled[0];
                if(!request_valid || src>=N || dst>=N || src==dst) begin error<=1;done<=1;end
                else if(distance(int'(src),int'(dst))==1) begin adjacent<=1;done<=1;end
                else state<=FILTER;
            end
            FILTER:begin // Cycle 2: evaluate all, retain first K safe in scan order.
                pool_first<=nsafe==0?first_fallback:first_safe;
                pool_other<=nsafe==1?legal:(nsafe==0?first_fallback:first_safe);
                result_checked<=popcount(check_entry);
                result_count<=nsafe==0?4'(N-2<2?N-2:2):4'(int'(nsafe)<K?int'(nsafe):K);
                result_fallback<=nsafe<2;state<=FIRST;
            end
            FIRST:begin // Cycle 3
                have[0]<=tv[1];chosen[0]<=ids[winner];cmask[0]<=masks[winner];clen[0]<=lengths[winner];state<=SECOND;
            end
            SECOND:begin // Cycle 4
                have[1]<=tv[1];chosen[1]<=ids[winner];cmask[1]<=masks[winner];clen[1]<=lengths[winner];cov[1]<=CW'(ts[1]);state<=THIRD;
            end
            THIRD:begin // Cycle 5: overlap with the union of the first two.
                have[2]<=tv[1];chosen[2]<=ids[winner];cmask[2]<=masks[winner];clen[2]<=lengths[winner];cov[2]<=CW'(ts[1]);state<=OUTPUT;
            end
            OUTPUT:begin // Cycle 6: path slots 0/1 map to existing shares 0/1; slot 2 is spare.
                valid1<=have[0];valid2<=have[1];valid3<=have[2];
                relay1<=have[0]?chosen[0]:0;relay2<=have[1]?chosen[1]:0;relay3<=have[2]?chosen[2]:0;
                mask1<=have[0]?cmask[0]:0;mask2<=have[1]?cmask[1]:0;mask3<=have[2]?cmask[2]:0;
                length1<=have[0]?clen[0]:0;length2<=have[1]?clen[1]:0;length3<=have[2]?clen[2]:0;
                overlap<=have[1]?cov[1]:0;overlap3<=have[2]?cov[2]:0;
                checked<=result_checked;count<=result_count;fallback<=result_fallback;done<=1;state<=IDLE;
            end
            default:state<=IDLE;
            endcase
        end
    end
    // synthesis translate_off
    initial if(NX<1 || NY<1 || N<2 || MAX_PATHS<1 || MAX_PATHS>10) $fatal(1,"Invalid selector dimensions/capacity");
    // synthesis translate_on
endmodule
