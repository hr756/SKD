// One initiated update at a time; concurrent updates from different peers
// are received independently. Simultaneous initiation for the SAME pair is
// deliberately unsupported, per the system contract.
module ni_multipath_xor_key_manager #(
    parameter NX=2,NY=2,EAw=2,V=2,PEERS=1<<EAw,EXTERNAL_CIPHER=0,
    // PUBLIC TEST KEY ONLY. Override before deployment.
    parameter [127:0] TEST_ROOT=128'h00112233445566778899aabbccddeeff
)(
    input wire clk,reset,
    input wire [EAw-1:0] local_addr,
    input wire [V-1:0] want,
    input wire [EAw-1:0] dest[V-1:0],
    input wire update_start,
    input wire [EAw-1:0] update_peer,
    input wire [NX*NY-1:0] bad_mask,
    input wire query_start,query_valid,
    input wire [EAw-1:0] query_peer,
    output wire [159:0] query_result,
    input wire [127:0] random1,random2,
    input wire random_valid,
    output wire random_consume,
    output wire [PEERS-1:0] ready,
    input wire [EAw-1:0] tx_peer,rx_peer,
    input wire tx_key_lock,rx_key_lock,
    input wire [31:0] rx_version,
    output wire [127:0] tx_key,rx_key,
    output wire tx_key_ready,rx_key_ready,
    output wire [31:0] tx_version,
    output wire rx_key_valid,
    output reg message_valid,
    input wire message_ready,
    output reg [EAw-1:0] message_dest,
    output reg [159:0] message,
    input wire receive_valid,
    output wire receive_ready,
    input wire [159:0] received,
    output wire busy,
    output reg error,
    output wire fallback,
    output wire cipher_request,
    output wire cipher_decrypt,
    output wire [127:0] shared_key,
    output wire [63:0] shared_block,
    input wire cipher_grant,external_done,
    input wire [63:0] external_result
);
    localparam XW=NX>1?$clog2(NX):1,IW=$clog2(NX*NY);
    localparam S_IDLE=0,S_RNG=1,S_ROUTE=2,S_E0=3,S_SEND0=5,
        S_E2=6,S_SEND1=8,S_READY=9,S_COMMIT=10,S_CONFIRM=11,S_INSTALL=12;
    reg [3:0] state;
    reg [EAw-1:0] peer,relay0,relay1;
    reg [15:0] epoch;
    reg [127:0] share0,share1,encrypted0;

    reg [15:0] versions[0:PEERS-1];
    reg [PEERS-1:0] established,seen0,seen1,ack_ready,ack_confirm;
    reg [127:0] incoming_key[0:PEERS-1];
    reg [15:0] incoming_epoch[0:PEERS-1];
    reg [2:0] receive_state;
    reg [EAw-1:0] receiving_peer;
    reg receiving_part;
    reg [15:0] receiving_epoch;
    reg [127:0] receive_cipher;
    wire [3:0] kind=received[159:156];
    wire [EAw-1:0] origin=EAw'(received[155:152]);
    wire [15:0] received_epoch=received[143:128];
    integer request_peer,ack_peer;
    function automatic [127:0] initial_key(input [EAw-1:0] a,b);
        reg [3:0] lo,hi;
        begin lo=4'(a<b?a:b);hi=4'(a<b?b:a);
            initial_key=TEST_ROOT ^ {120'b0,lo,hi};end
    endfunction
    function automatic [31:0] metadata(input [3:0] typ,input [EAw-1:0] target,
        input [15:0] ver,input via);
        metadata={typ,4'(local_addr),4'(target),via,3'b0,ver};
    endfunction
    assign ready=established;
    assign tx_version={16'b0,versions[tx_peer]};
    assign rx_key_valid=rx_version[31:16]==0 &&
        (rx_version[15:0]==versions[rx_peer] ||
         (versions[rx_peer]!=0 && rx_version[15:0]==versions[rx_peer]-16'd1));
    assign busy=state!=S_IDLE;
    assign receive_ready=receive_state==0 && !install_busy && state!=S_INSTALL;
    assign random_consume=route_start;
    wire route_done,route_adjacent,route_error,route_valid0,route_valid1,route_busy;
    wire [IW-1:0] route_relay0,route_relay1;
    wire route_start=state==S_RNG && random_valid && !route_busy && !query_owner;
    localparam N=NX*NY,CW=$clog2(N+1),LW=$clog2(2*(NX+NY-2)+1)>0?$clog2(2*(NX+NY-2)+1):1;
    reg query_pending,query_owner,query_request_valid,management_fallback;
    reg [EAw-1:0] query_target;
    reg [159:0] query_snapshot;
    wire query_launch=query_pending && !route_busy && !query_owner && !route_start && state!=S_ROUTE;
    wire [IW-1:0] query_dst=IW'((query_target>>XW)*NX+(query_target&((1<<XW)-1)));
    wire [N-1:0] route_mask0,route_mask1;
    wire [LW-1:0] route_length0,route_length1;
    wire [CW-1:0] route_overlap,route_checked;
    wire [3:0] route_count;
    wire route_fallback;
    wire [31:0] query_status={3'b0,route_fallback,8'(route_checked),8'(route_overlap),
        route_count,(route_done && !route_adjacent && !route_error &&
        (!route_valid0 || (route_fallback && route_count==2))),
        route_error,route_valid1,route_valid0,route_adjacent,route_done,1'b0,1'b1};
    wire [31:0] query_relay0={8'b0,8'(route_length0),16'(((route_relay0/NX)<<XW)|(route_relay0%NX))};
    wire [31:0] query_relay1={8'b0,8'(route_length1),16'(((route_relay1/NX)<<XW)|(route_relay1%NX))};
    assign query_result=(query_pending || query_owner)?
        {query_snapshot[159:32],(query_snapshot[31:0]&32'hfffffffb)|32'h2}:query_snapshot;
    assign fallback=management_fallback;
    always @(posedge clk or posedge reset) begin
        if(reset) begin
            query_pending<=0;query_owner<=0;query_request_valid<=0;query_target<=0;
            query_snapshot<=160'b1;management_fallback<=0;
        end else begin
            if(query_start && !query_pending && !query_owner) begin
                query_pending<=1;query_target<=query_peer;query_request_valid<=query_valid;
            end
            if(query_launch) begin query_pending<=0;query_owner<=1;end
            if(query_owner && route_done && !route_busy) begin
                query_snapshot<={32'(route_mask1),32'(route_mask0),query_relay1,query_relay0,query_status};
                query_owner<=0;
            end
            if(route_start) management_fallback<=0;
            else if(state==S_ROUTE && route_done && !query_owner) management_fallback<=route_fallback;
        end
    end
    wire [IW-1:0] src_id=IW'((local_addr>>XW)*NX+(local_addr&((1<<XW)-1)));
    wire [IW-1:0] dst_id=IW'((peer>>XW)*NX+(peer&((1<<XW)-1)));
    ni_multipath_selector #(.NX(NX),.NY(NY)) selector(
        .clk(clk),.reset(reset),.start(route_start || query_launch),.request_valid(route_start || query_request_valid),
        .src(src_id),.dst(route_start?dst_id:query_dst),.bad_mask(bad_mask),.busy(route_busy),
        .done(route_done),.adjacent(route_adjacent),.error(route_error),
        .valid1(route_valid0),.valid2(route_valid1),.fallback(route_fallback),
        .relay1(route_relay0),.relay2(route_relay1),.mask1(route_mask0),.mask2(route_mask1),
        .valid3(),.relay3(),.mask3(),.length3(),.overlap3(),
        .length1(route_length0),.length2(route_length1),.overlap(route_overlap),.checked(route_checked),.count(route_count));
    // Management has dedicated 128-bit XOR lanes; DATA alone uses the shared core.
    // Keep the old optional cipher interface inactive for existing instantiations.
    assign cipher_request=1'b0;
    assign cipher_decrypt=1'b0;
    assign shared_key=128'b0;
    assign shared_block=64'b0;
    always @* begin
        request_peer=-1;
        for(integer i=V-1;i>=0;i=i-1)
            if(want[i] && dest[i]!=local_addr && !established[dest[i]] &&
               !seen0[dest[i]] && !seen1[dest[i]]) request_peer=int'(dest[i]);
        ack_peer=-1;
        for(integer i=PEERS-1;i>=0;i=i-1)
            if(ack_ready[i] || ack_confirm[i]) ack_peer=i;
        message_valid=0;message_dest=peer;message=0;
        if(ack_peer>=0) begin
            message_valid=1;message_dest=EAw'(ack_peer);
            message={metadata(ack_confirm[ack_peer]?4'd4:4'd2,EAw'(ack_peer),
                incoming_epoch[ack_peer],0),128'b0};
        end else if(state==S_SEND0 || state==S_SEND1) begin
            message_valid=1;message_dest=state==S_SEND0?relay0:relay1;
            message={metadata(state==S_SEND0?4'd0:4'd1,peer,epoch,message_dest!=peer),
                encrypted0};
        end else if(state==S_COMMIT) begin
            message_valid=1;message_dest=peer;message={metadata(4'd3,peer,epoch,0),128'b0};
        end
    end
    // One 32-bit true dual-port RAM stores current and previous pair keys.
    // Port A is shared by the TX cache and the rare atomic key installation;
    // port B fills the RX cache. No reset on RAM or synchronous read registers.
    localparam AW=$clog2(PEERS*8);
    (* ram_style="block" *) reg [31:0] key_words[0:PEERS*8-1];
    reg [31:0] ram_a,ram_b,install_old;
    reg [127:0] tx_cache,rx_cache;
    reg [EAw-1:0] tx_cached_peer,rx_cached_peer,install_peer;
    reg [15:0] tx_cached_version,rx_cached_version;
    reg tx_cached,rx_cached,tx_loading,rx_loading;
    reg [2:0] tx_step,rx_step,install_phase;
    reg [1:0] install_word;
    reg install_busy,install_done,install_receiver;
    // Accumulation and receiver installation never need this RAM read port
    // together. Select the address first to avoid replicating all 128 RAM bits.
    wire [EAw-1:0] accumulator_peer=(install_busy && install_receiver)?install_peer:receiving_peer;
    wire [127:0] accumulator_value=incoming_key[accumulator_peer];
    wire [127:0] install_key=install_receiver?accumulator_value:(share0^share1);
    wire [127:0] tx_initial=initial_key(local_addr,tx_peer);
    wire [127:0] rx_initial=initial_key(local_addr,rx_peer);
    wire [127:0] install_initial=initial_key(local_addr,install_peer);
    wire installing=install_busy || state==S_INSTALL || receive_state==4 || install_done;
    wire tx_match=tx_cached_peer==tx_peer && tx_cached_version==versions[tx_peer];
    wire rx_match=rx_cached_peer==rx_peer && rx_cached_version==rx_version[15:0];
    assign tx_key_ready=!installing && tx_cached && tx_match;
    assign rx_key_ready=!installing && rx_cached && rx_match;
    assign tx_key=tx_cache;
    assign rx_key=rx_cache;
    wire [AW-1:0] address_a=install_busy ?
        AW'(int'(install_peer)*8+(install_phase==2?4:0)+int'(install_word)):
        AW'(int'(tx_cached_peer)*8+int'(tx_step[2:1]));
    wire [AW-1:0] address_b=AW'(int'(rx_cached_peer)*8+
        (rx_cached_version!=versions[rx_cached_peer]?4:0)+int'(rx_step[2:1]));
    always @(posedge clk) begin
        ram_a<=key_words[address_a];
        ram_b<=key_words[address_b];
        if(!reset && install_busy && (install_phase==2 || install_phase==3))
            key_words[address_a]<=install_phase==2?install_old:install_key[install_word*32+:32];
    end
    always @(posedge clk or posedge reset) begin
        if(reset) begin
            tx_cache<=0;rx_cache<=0;tx_cached_peer<=0;rx_cached_peer<=0;
            tx_cached_version<=0;rx_cached_version<=0;
            tx_cached<=0;rx_cached<=0;tx_loading<=0;rx_loading<=0;tx_step<=0;rx_step<=0;
            install_busy<=0;install_done<=0;install_receiver<=0;install_peer<=0;
            install_old<=0;install_word<=0;install_phase<=0;
        end else begin
            install_done<=0;
            if(installing) begin
                if(!tx_key_lock) tx_cached<=0;
                if(!rx_key_lock) rx_cached<=0;
                tx_loading<=0;rx_loading<=0;
            end else begin
                if(!tx_key_lock) begin
                    if(versions[tx_peer]==0) begin
                        tx_cache<=tx_initial;tx_cached_peer<=tx_peer;tx_cached_version<=0;
                        tx_cached<=1;tx_loading<=0;
                    end else if(!tx_match || (!tx_cached && !tx_loading)) begin
                        tx_cached_peer<=tx_peer;tx_cached_version<=versions[tx_peer];
                        tx_cached<=0;tx_loading<=1;tx_step<=0;
                    end else if(tx_loading) begin
                        tx_step<=tx_step+1'b1;
                        if(tx_step[0]) tx_cache[tx_step[2:1]*32+:32]<=ram_a;
                        if(tx_step==7) begin tx_loading<=0;tx_cached<=1;end
                    end
                end
                if(!rx_key_lock) begin
                    if(rx_version[15:0]==0) begin
                        rx_cache<=rx_initial;rx_cached_peer<=rx_peer;rx_cached_version<=0;
                        rx_cached<=1;rx_loading<=0;
                    end else if(!rx_match || (!rx_cached && !rx_loading)) begin
                        rx_cached_peer<=rx_peer;rx_cached_version<=rx_version[15:0];
                        rx_cached<=0;rx_loading<=1;rx_step<=0;
                    end else if(rx_loading) begin
                        rx_step<=rx_step+1'b1;
                        if(rx_step[0]) rx_cache[rx_step[2:1]*32+:32]<=ram_b;
                        if(rx_step==7) begin rx_loading<=0;rx_cached<=1;end
                    end
                end
            end
            if(!install_busy && !install_done && (state==S_INSTALL || receive_state==4)) begin
                install_busy<=1;install_receiver<=receive_state==4;
                install_peer<=receive_state==4?receiving_peer:peer;
                install_word<=0;install_phase<=0;
            end else if(install_busy) begin
                case(install_phase)
                0:install_phase<=1; // synchronous current-key read
                1:begin
                    install_old<=versions[install_peer]==0?
                        install_initial[install_word*32+:32]:ram_a;
                    install_phase<=2;
                end
                2:install_phase<=3; // write previous-key word
                3:begin // write current-key word
                    install_phase<=0;install_word<=install_word+1'b1;
                    if(install_word==3) begin install_busy<=0;install_done<=1;end
                end
                default:install_phase<=0;
                endcase
            end
        end
    end
    always @(posedge clk or posedge reset) begin
        if(reset) begin
            state<=S_IDLE;peer<=0;relay0<=0;relay1<=0;epoch<=0;
            share0<=0;share1<=0;encrypted0<=0;
            established<=0;seen0<=0;seen1<=0;ack_ready<=0;ack_confirm<=0;
            receive_state<=0;receiving_peer<=0;receiving_part<=0;receiving_epoch<=0;
            receive_cipher<=0;error<=0;
            for(integer i=0;i<PEERS;i=i+1) begin
                versions[i]<=0;incoming_epoch[i]<=0;
            end
        end else begin
            if(state==S_IDLE && (update_start || request_peer>=0)) begin
                if((update_start?update_peer:EAw'(request_peer))==local_addr ||
                    versions[update_start?update_peer:EAw'(request_peer)]==16'hffff) error<=1;
                else begin
                    peer<=update_start?update_peer:EAw'(request_peer);
                    epoch<=versions[update_start?update_peer:EAw'(request_peer)]+16'd1;
                    established[update_start?update_peer:EAw'(request_peer)]<=0;
                    state<=S_RNG;
                end
            end
            if(random_consume) begin
                if((random1^random2)==0) begin /* discard disabling key */ end
                else begin
                    share0<=random1;share1<=random2;state<=S_ROUTE;
                end
            end
            if(state==S_ROUTE && route_done) begin
                if(route_error || (!route_adjacent && !(route_valid0 && route_valid1))) begin
                    error<=1;state<=S_IDLE;
                end else begin
                    relay0<=route_adjacent?peer:EAw'(((route_relay0/NX)<<XW)|(route_relay0%NX));
                    relay1<=route_adjacent?peer:EAw'(((route_relay1/NX)<<XW)|(route_relay1%NX));
                    state<=S_E0;
                end
            end
            if(message_valid && message_ready) begin
                if(ack_peer>=0) begin
                    if(ack_confirm[ack_peer]) ack_confirm[ack_peer]<=0;
                    else ack_ready[ack_peer]<=0;
                end else case(state)
                    S_SEND0:state<=S_E2;
                    S_SEND1:state<=S_READY;
                    S_COMMIT:state<=S_CONFIRM;
                    default:;
                endcase
            end
            if(receive_valid && receive_ready) begin
                if(received[151:148]!=4'(local_addr) || origin==local_addr)
                    error<=1;
                else if(kind<=1) begin
                    if((kind==0 && seen0[origin]) || (kind==1 && seen1[origin]) ||
                       received_epoch!=versions[origin]+16'd1 ||
                       ((seen0[origin] || seen1[origin]) && incoming_epoch[origin]!=received_epoch))
                        error<=1;
                    else begin
                        receiving_peer<=origin;receiving_part<=kind[0];receiving_epoch<=received_epoch;
                        receive_cipher<=received[127:0];receive_state<=3;
                    end
                end else if(kind==2 && state==S_READY && origin==peer && received_epoch==epoch) begin
                    state<=S_INSTALL;
                end else if(kind==3 && seen0[origin] && seen1[origin] && received_epoch==incoming_epoch[origin]) begin
                    receiving_peer<=origin;receiving_epoch<=received_epoch;receive_state<=4;
                end else if(kind==4 && state==S_CONFIRM && origin==peer && received_epoch==epoch) begin
                    established[peer]<=1;state<=S_IDLE;
                end else error<=1;
            end
            if(install_done) begin
                if(install_receiver) begin
                    versions[receiving_peer]<=receiving_epoch;established[receiving_peer]<=1;
                    seen0[receiving_peer]<=0;seen1[receiving_peer]<=0;
                    ack_confirm[receiving_peer]<=1;receive_state<=0;
                end else begin versions[peer]<=epoch;state<=S_COMMIT;end
            end
            if(receive_state==3) begin
                incoming_epoch[receiving_peer]<=receiving_epoch;
                if(receiving_part) begin
                    seen1[receiving_peer]<=1;
                    if(seen0[receiving_peer]) ack_ready[receiving_peer]<=1;
                end else begin
                    seen0[receiving_peer]<=1;
                    if(seen1[receiving_peer]) ack_ready[receiving_peer]<=1;
                end
                receive_state<=0;
            end
            // Plaintext SHARE staging: no mask or cipher operation.
            if(state==S_E0) begin
                encrypted0<=share0;
                state<=S_SEND0;
            end
            if(state==S_E2) begin
                encrypted0<=share1;
                state<=S_SEND1;
            end
            // Accepted plaintext SHARE is accumulated on the next edge.

        end
    end
    // Validity/version bits guard uninitialized storage. Avoid asynchronous
    // reset on wide tables so synthesis can use distributed RAM.
    always @(posedge clk) if(!reset) begin
        if(receive_state==3) begin
            incoming_key[receiving_peer]<=receive_cipher ^
                ((seen0[receiving_peer] || seen1[receiving_peer])?accumulator_value:128'b0);
        end
    end
    // synthesis translate_off
    initial if(EAw>4 || NX*NY<2) $fatal(1,"key manager requires <=16 packed NI addresses");
    // synthesis translate_on
endmodule
