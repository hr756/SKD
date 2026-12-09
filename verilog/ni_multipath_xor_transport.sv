// NI packet transport: hardware control-packet relay, XOR payloads and
// 128-bit share updates. Credits correspond to the bounded encrypted ingress
// queues. Separate bounded plaintext occupancy prevents receive FIFO overflow.
module ni_multipath_xor_transport #(
    parameter NX=2,NY=2,V=2,EAw=2,LB=4,Fw=34+V,
    parameter [127:0] TEST_ROOT=128'h00112233445566778899aabbccddeeff
)(
    input wire clk,reset,
    input wire [EAw-1:0] local_addr,
    input wire [127:0] random1,random2,
    input wire random_valid,
    output wire random_consume,
    input wire [NX*NY-1:0] bad_mask,
    input wire query_start,query_valid,
    input wire [EAw-1:0] query_peer,
    output wire [159:0] query_result,
    input wire update_start,
    input wire [EAw-1:0] update_peer,
    output wire update_busy,
    output wire [(1<<EAw)-1:0] pair_ready,
    output wire route_fallback,
    input wire [V-1:0] tx_grant,tx_full,tx_want,
    input wire [EAw-1:0] tx_dest[V-1:0],
    input wire [Fw-1:0] tx_plain,
    input wire tx_plain_wr,
    output reg [V-1:0] tx_pending,tx_control_request,
    output wire [EAw-1:0] control_dest,
    input wire [Fw-1:0] control_header,
    output reg [Fw-1:0] tx_wire,
    output reg tx_wire_wr,
    input wire [Fw-1:0] rx_wire,
    input wire rx_wire_wr,
    output wire [Fw-1:0] inspection_flit,
    input wire [EAw-1:0] inspection_source,
    output wire [Fw-1:0] rx_plain,
    output wire rx_plain_wr,
    input wire [V-1:0] rx_fifo_pop,
    output reg [V-1:0] rx_credit,
    output wire rx_key_error
);
    localparam PW=LB>1?$clog2(LB):1,CW=$clog2(LB+1),VW=V>1?$clog2(V):1;
    (* ram_style="distributed" *) reg [Fw-1:0] queue[0:V*LB-1];
    reg [PW-1:0] rdptr[0:V-1],wrptr[0:V-1];
    reg [CW-1:0] occupancy[0:V-1],plain_occupancy[0:V-1];
    reg [V-1:0] pop,push;
    reg [2:0] receive_state;
    localparam RX_ARB=0,RX_SELECT=1,RX_DATA=2,RX_CONTROL=3,RX_MESSAGE=4;
    reg [VW-1:0] receive_vc,round_robin;
    integer selected,arb_selected;
    reg [2:0] control_received;
    reg [159:0] control_input;
    reg [EAw-1:0] receive_peer,control_source;
    reg forward_valid,control_valid;
    reg [159:0] forward_message,control_message;
    reg [EAw-1:0] forward_dest,control_target;
    reg [2:0] control_word;
    reg transmit_active;
    reg [VW-1:0] transmit_vc;
    wire [127:0] send_key,receive_key;
    wire [31:0] send_version,receive_version,packet_version;
    wire send_key_ready,receive_key_ready,send_key_lock,receive_key_lock;
    wire receive_key_valid,manager_error,stream_error,manager_busy;
    wire message_valid,message_ready,receive_message_valid,receive_message_ready;
    wire [159:0] message;
    wire [EAw-1:0] message_dest;
    wire tx_in_ready,tx_out_valid,tx_out_ready,tx_idle;
    wire [Fw-1:0] tx_out_flit;
    wire rx_in_ready,rx_out_valid,rx_out_ready,rx_idle;
    reg rx_in_valid;
    wire [Fw-1:0] rx_in_flit=inspection_flit;
    wire [Fw-1:0] rx_out_flit;
    reg transport_error;
    integer tx_selected;
    wire [EAw-1:0] send_peer=tx_dest[transmit_active?transmit_vc:(tx_selected<0?0:tx_selected)];
    wire control_active=control_valid && !transmit_active;
    assign control_dest=control_target;
    assign inspection_flit=(selected>=0)?queue[selected*LB+rdptr[selected]]:{Fw{1'b0}};
    assign rx_key_error=transport_error|manager_error|stream_error;
    assign update_busy=manager_busy || transmit_active;
    assign message_ready=!control_valid && !forward_valid;
    assign receive_message_valid=receive_state==RX_MESSAGE &&
        control_input[151:148]==4'(local_addr) && !control_input[147];
    wire [2:0] cipher_request,cipher_grant,cipher_done;
    wire management_decrypt;
    wire [127:0] cipher_key[0:2];
    wire [63:0] cipher_block[0:2],cipher_result[0:2];
    ni_xor_shared shared_xor(.clk(clk),.reset(reset),
        .request(cipher_request),.decrypt({management_decrypt,2'b10}),
        .key(cipher_key),.block_in(cipher_block),.grant(cipher_grant),
        .done(cipher_done),.result(cipher_result));
    ni_multipath_xor_key_manager #(.EXTERNAL_CIPHER(1),.NX(NX),.NY(NY),.EAw(EAw),.V(V),.TEST_ROOT(TEST_ROOT)) manager(
        .clk(clk),.reset(reset),.local_addr(local_addr),.want(tx_want),.dest(tx_dest),
        .query_start(query_start),.query_valid(query_valid),.query_peer(query_peer),.query_result(query_result),
        .update_start(update_start && !transmit_active),.update_peer(update_peer),.bad_mask(bad_mask),
        .random1(random1),.random2(random2),.random_valid(random_valid),.random_consume(random_consume),
        .ready(pair_ready),.tx_peer(send_peer),.rx_peer(receive_peer),.tx_key_lock(send_key_lock),.rx_key_lock(receive_key_lock),.rx_version(packet_version),
        .tx_key(send_key),.rx_key(receive_key),.tx_key_ready(send_key_ready),.rx_key_ready(receive_key_ready),.tx_version(send_version),.rx_key_valid(receive_key_valid),
        .message_valid(message_valid),.message_ready(message_ready),.message_dest(message_dest),.message(message),
        .receive_valid(receive_message_valid),.receive_ready(receive_message_ready),.received(control_input),
        .busy(manager_busy),.error(manager_error),.fallback(route_fallback),
        .cipher_request(cipher_request[2]),.cipher_decrypt(management_decrypt),
        .shared_key(cipher_key[2]),.shared_block(cipher_block[2]),
        .cipher_grant(cipher_grant[2]),.external_done(cipher_done[2]),.external_result(cipher_result[2]));
    ni_multipath_xor_tx_stream #(.V(V),.Fw(Fw),.EXTERNAL_CIPHER(1)) sender(
        .clk(clk),.reset(reset),.key(send_key),.key_ready(send_key_ready),.version(send_version),
        .in_flit(tx_plain),.in_valid(tx_plain_wr),.in_ready(tx_in_ready),
        .out_flit(tx_out_flit),.out_valid(tx_out_valid),.out_ready(tx_out_ready),.idle(tx_idle),.key_lock(send_key_lock),
        .cipher_request(cipher_request[0]),.cipher_key(cipher_key[0]),.cipher_block(cipher_block[0]),
        .cipher_grant(cipher_grant[0]),.external_done(cipher_done[0]),.external_result(cipher_result[0]));
    ni_multipath_xor_rx_stream #(.V(V),.Fw(Fw),.EXTERNAL_CIPHER(1)) receiver(
        .clk(clk),.reset(reset),.key(receive_key),.key_ready(receive_key_ready),.key_valid(receive_key_valid),
        .in_flit(rx_in_flit),.in_valid(rx_in_valid),.in_ready(rx_in_ready),
        .version(packet_version),
        .out_flit(rx_out_flit),.out_valid(rx_out_valid),.out_ready(rx_out_ready),
        .error(stream_error),.idle(rx_idle),.key_lock(receive_key_lock),
        .cipher_request(cipher_request[1]),.cipher_key(cipher_key[1]),.cipher_block(cipher_block[1]),
        .cipher_grant(cipher_grant[1]),.external_done(cipher_done[1]),.external_result(cipher_result[1]));
    assign rx_plain=rx_out_flit;
    assign rx_plain_wr=rx_out_valid && rx_out_ready;
    assign rx_out_ready=plain_occupancy[receive_vc]<LB;
    assign tx_out_ready=transmit_active && tx_grant[transmit_vc] &&
        !tx_full[transmit_vc] && !(control_active && transmit_vc==0);
    always @* begin
        tx_selected=-1;
        for(integer i=0;i<V;i=i+1) if(tx_grant[i]) tx_selected=i;
        tx_pending={V{1'b1}};tx_control_request=0;
        for(integer i=0;i<V;i=i+1) begin
            if(transmit_active) tx_pending[i]=!(transmit_vc==i && tx_in_ready);
            else tx_pending[i]=!tx_in_ready || !pair_ready[tx_dest[i]];
        end
        if(control_active) begin tx_control_request[0]=1;tx_pending[0]=1;end
        if(transmit_active && tx_out_valid) tx_control_request[transmit_vc]=1;
        tx_wire=tx_out_flit;tx_wire_wr=tx_out_valid && tx_out_ready;
        // DATA header reserves type 00; application hdr_data remains intact.
        if(tx_wire[Fw-1]) tx_wire[31:30]=0;
        if(control_active && tx_grant[0] && !tx_full[0]) begin
            tx_wire=control_header;
            tx_wire[32+:V]={{(V-1){1'b0}},1'b1};
            if(control_word==0) begin
                tx_wire[Fw-1:Fw-2]=2'b10;tx_wire[31:30]=2'b10;
            end else begin
                tx_wire[Fw-1:Fw-2]=control_word==5?2'b01:2'b00;
                tx_wire[31:0]=control_message[160-32*control_word+:32];
            end
            tx_wire_wr=!tx_full[0];
        end
        pop=0;push=0;rx_credit=0;rx_in_valid=0;
        for(integer i=0;i<V;i=i+1)
            push[i]=rx_wire_wr && rx_wire[32+i];
        if(selected>=0 && occupancy[selected]!=0) begin
            case(receive_state)
            RX_SELECT:begin
                if(!rx_in_flit[Fw-1]) pop[selected]=1;
                else if(rx_in_flit[31:30]==0) begin rx_in_valid=1;pop[selected]=rx_in_ready;end
                else pop[selected]=1;
            end
            RX_DATA:begin
                if(!rx_idle) begin rx_in_valid=1;pop[selected]=rx_in_ready;end
            end
            RX_CONTROL:pop[selected]=1;
            default:;
            endcase
        end
        rx_credit=pop;
    end
    // Split VC arbitration from queue read/parse. The arbitration result is
    // registered in RX_ARB, so occupancy does not feed the wide FIFO read mux
    // and control-flit parser in the same cycle.
    always @* begin
        arb_selected=-1;
        for(integer offset=V-1;offset>=0;offset=offset-1)
            if(occupancy[(int'(round_robin)+offset)%V]!=0)
                arb_selected=(int'(round_robin)+offset)%V;
        selected=receive_state==RX_ARB?-1:int'(receive_vc);
    end
    // Data memory is deliberately not reset; occupancy controls visibility.
    // Separate synchronous writes allow LUTRAM inference instead of reset FFs.
    integer input_vc;
    always @* begin
        input_vc=0;
        for(integer q=0;q<V;q=q+1) if(rx_wire[32+q]) input_vc=q;
    end
    always @(posedge clk) if(!reset && rx_wire_wr)
        queue[input_vc*LB+wrptr[input_vc]]<=rx_wire;
    always @(posedge clk or posedge reset) begin
        if(reset) begin
            receive_state<=RX_ARB;receive_vc<=0;round_robin<=0;control_received<=0;
            control_input<=0;receive_peer<=0;control_source<=0;
            forward_valid<=0;control_valid<=0;forward_message<=0;control_message<=0;
            forward_dest<=0;control_target<=0;control_word<=0;
            transmit_active<=0;transmit_vc<=0;transport_error<=0;
            for(integer i=0;i<V;i=i+1) begin
                rdptr[i]<=0;wrptr[i]<=0;occupancy[i]<=0;plain_occupancy[i]<=0;
            end
        end else begin
            for(integer i=0;i<V;i=i+1) begin
                if(push[i]) begin
                    wrptr[i]<=wrptr[i]==LB-1?0:wrptr[i]+1'b1;
                    if(occupancy[i]==LB && !pop[i]) transport_error<=1;
                end
                if(pop[i]) rdptr[i]<=rdptr[i]==LB-1?0:rdptr[i]+1'b1;
                occupancy[i]<=occupancy[i]+CW'(push[i])-CW'(pop[i]);
                plain_occupancy[i]<=plain_occupancy[i]+CW'(rx_plain_wr && rx_plain[32+i])-CW'(rx_fifo_pop[i]);
            end
            if(tx_plain_wr && tx_in_ready && !transmit_active) begin
                transmit_active<=1;transmit_vc<=VW'(tx_selected);
            end
            if(tx_wire_wr && !(control_active && tx_grant[0]) && tx_wire[Fw-2])
                transmit_active<=0;
            if(control_active && tx_grant[0] && tx_wire_wr) begin
                if(control_word==5) begin control_valid<=0;control_word<=0;end
                else control_word<=control_word+1'b1;
            end
            if(!control_valid) begin
                if(forward_valid) begin
                    control_valid<=1;control_message<=forward_message;control_target<=forward_dest;
                    control_word<=0;forward_valid<=0;
                end else if(message_valid) begin
                    control_valid<=1;control_message<=message;control_target<=message_dest;control_word<=0;
                end
            end
            case(receive_state)
            RX_ARB:if(arb_selected>=0) begin
                receive_vc<=VW'(arb_selected);receive_state<=RX_SELECT;
            end
            RX_SELECT:if(selected>=0 && pop[selected]) begin
                round_robin<=VW'((selected+1)%V);
                if(!rx_in_flit[Fw-1]) transport_error<=1;
                else if(rx_in_flit[31:30]==0) begin
                    receive_peer<=inspection_source;receive_state<=RX_DATA;
                end else if(rx_in_flit[31:30]==2'b10 && !rx_in_flit[Fw-2]) begin
                    receive_state<=RX_CONTROL;control_received<=0;control_source<=inspection_source;
                end else transport_error<=1;
            end
            RX_DATA:if(rx_idle) receive_state<=RX_ARB;
            RX_CONTROL:if(pop[receive_vc]) begin
                control_input<={control_input[127:0],rx_in_flit[31:0]};
                if(rx_in_flit[Fw-1] || rx_in_flit[Fw-2]!=(control_received==4)) begin
                    transport_error<=1;receive_state<=RX_ARB;
                end else if(control_received==4) receive_state<=RX_MESSAGE;
                else control_received<=control_received+1'b1;
            end
            RX_MESSAGE:begin
                if(control_input[151:148]!=4'(local_addr)) begin
                    if(!control_input[147] || control_input[155:152]!=4'(control_source) ||
                       control_input[159:156]>1) begin
                        transport_error<=1;receive_state<=RX_ARB;
                    end else if(!forward_valid) begin
                        forward_message<=control_input;
                        forward_message[147]<=0;
                        forward_dest<=EAw'(control_input[151:148]);forward_valid<=1;
                        receive_state<=RX_ARB;
                    end
                end else if(control_input[147]) begin
                    transport_error<=1;receive_state<=RX_ARB;
                end else if(receive_message_ready) begin
                    receive_peer<=EAw'(control_input[155:152]);receive_state<=RX_ARB;
                end
            end
            default:receive_state<=RX_ARB;
            endcase
        end
    end
    // synthesis translate_off
    initial if(LB<2 || V<1) $fatal(1,"XOR transport needs LB>=2");
    always @(posedge clk) if(!reset && tx_plain_wr && !tx_in_ready)
        $fatal(1,"DMA ignored crypto backpressure");
    // synthesis translate_on
endmodule
