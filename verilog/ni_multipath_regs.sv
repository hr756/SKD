// NI MMIO adapter. External addresses use packed {y,x}; selector uses y*NX+x.
// These previously reserved words do not overlap DMA or XOR status registers.
module ni_multipath_regs #(
    parameter NX=2, NY=2, EAw=2, S_Aw=8, EXTERNAL_SELECTOR=0,
    parameter [31:0] INITIAL_BAD_MASK=0
)(
    input wire clk, reset,
    input wire [EAw-1:0] local_addr,
    input wire [S_Aw-1:0] addr,
    input wire [31:0] wdata,
    input wire store,
    output reg hit,
    output reg [31:0] rdata,
    output wire query_start,query_valid,
    output wire [EAw-1:0] query_peer,
    input wire [159:0] query_result,
    output wire [31:0] configured_bad_mask
);
    localparam N=NX*NY;
    localparam IW=N>1 ? $clog2(N) : 1;
    localparam CW=$clog2(N+1);
    localparam LW=$clog2(2*(NX+NY-2)+1)>0 ? $clog2(2*(NX+NY-2)+1) : 1;
    localparam XW=NX>1 ? $clog2(NX) : 1;
    localparam YW=NY>1 ? $clog2(NY) : 1;
    wire busy, done, adjacent, error, valid1, valid2, fallback;
    wire [IW-1:0] relay1, relay2;
    wire [N-1:0] mask1, mask2;
    wire [LW-1:0] length1, length2;
    wire [CW-1:0] overlap, checked;
    wire [3:0] count;
    reg [N-1:0] bad_mask;
    assign configured_bad_mask=32'(bad_mask);
    wire [15:0] src_addr=16'(local_addr);
    wire [15:0] dst_addr=wdata[15:0];
    wire [15:0] sx=src_addr & ((1<<XW)-1);
    wire [15:0] sy=(src_addr>>XW) & ((1<<YW)-1);
    wire [15:0] dx=dst_addr & ((1<<XW)-1);
    wire [15:0] dy=(dst_addr>>XW) & ((1<<YW)-1);
    wire request_valid=(src_addr>>(XW+YW))==0 && (dst_addr>>(XW+YW))==0 &&
        sx<NX && dx<NX && sy<NY && dy<NY;
    wire start=store && addr==6;
    always @(posedge clk or posedge reset) begin
        if(reset) bad_mask<=N'(INITIAL_BAD_MASK);
        else if(store && addr==23 && !busy) bad_mask<=N'(wdata);
    end
    assign query_start=start;
    assign query_valid=request_valid;
    assign query_peer=EAw'(wdata);
    generate if(EXTERNAL_SELECTOR) begin: shared_selector
        assign busy=query_result[1];
        assign done=query_result[2];assign adjacent=query_result[3];
        assign valid1=query_result[4];assign valid2=query_result[5];
        assign error=query_result[6];assign fallback=query_result[28];
        assign count=query_result[11:8];assign overlap=CW'(query_result[19:12]);
        assign checked=CW'(query_result[27:20]);
        assign relay1=IW'((query_result[47:32]>>XW)*NX+(query_result[47:32]&((1<<XW)-1)));
        assign relay2=IW'((query_result[79:64]>>XW)*NX+(query_result[79:64]&((1<<XW)-1)));
        assign length1=LW'(query_result[55:48]);assign length2=LW'(query_result[87:80]);
        assign mask1=N'(query_result[127:96]);assign mask2=N'(query_result[159:128]);
    end else begin: local_selector
    ni_multipath_selector #(.NX(NX),.NY(NY)) selector (
        .clk(clk),.reset(reset),.start(start),.request_valid(request_valid),
        .src(IW'(sy*NX+sx)),.dst(IW'(dy*NX+dx)),.bad_mask(bad_mask),
        .busy(busy),.done(done),.adjacent(adjacent),.error(error),
        .valid1(valid1),.valid2(valid2),.fallback(fallback),.relay1(relay1),.relay2(relay2),
        .mask1(mask1),.mask2(mask2),.valid3(),.relay3(),.mask3(),.length3(),.overlap3(),
        .length1(length1),.length2(length2),
        .overlap(overlap),.checked(checked),.count(count)
    );
    end endgenerate
    always @* begin
        hit=1; rdata=0;
        case(addr)
        6: ; // destination write starts search, read zero
        7: begin
            rdata[0]=1; rdata[1]=busy; rdata[2]=done; rdata[3]=adjacent;
            rdata[4]=valid1; rdata[5]=valid2; rdata[6]=error;
            rdata[7]=done && !adjacent && !error && (!valid1 || (fallback && count==2));
            rdata[11:8]=count; rdata[19:12]=8'(overlap);
            rdata[27:20]=8'(checked);
            rdata[28]=fallback;
        end
        15: begin
            rdata[15:0]=16'(((relay1/NX)<<XW)|(relay1%NX));
            rdata[23:16]=8'(length1);
        end
        22: begin
            rdata[15:0]=16'(((relay2/NX)<<XW)|(relay2%NX));
            rdata[23:16]=8'(length2);
        end
        23: rdata=32'(bad_mask);
        31: rdata=32'(mask1);
        38: rdata=32'(mask2);
        default: hit=0;
        endcase
        if(EXTERNAL_SELECTOR) case(addr)
        7:rdata=query_result[31:0];
        15:rdata=query_result[63:32];
        22:rdata=query_result[95:64];
        31:rdata=query_result[127:96];
        38:rdata=query_result[159:128];
        default:;
        endcase
    end
    // synthesis translate_off
    initial if(N>32 || EAw>16 || S_Aw<6)
        $fatal(1,"Multipath MMIO supports at most 32 routers and 16-bit addresses");
    // synthesis translate_on
endmodule
