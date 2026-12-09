// Multipath XOR packet adapter Clear routing header + clear key-version word.
// Payload words, including CRC/padding, XOR alternating 64-bit key halves.
// Word-aligned ISO/IEC 7816-style padding is always added and then removed.
// Key-half position resets per packet; no message authentication is provided.
module ni_multipath_xor_tx_stream #(
    parameter V=2, Fw=34+V, EXTERNAL_CIPHER=0
)(
    input wire clk,reset,
    input wire [127:0] key,
    input wire key_ready,
    input wire [31:0] version,
    input wire [Fw-1:0] in_flit,
    input wire in_valid,
    output wire in_ready,
    output reg [Fw-1:0] out_flit,
    output wire out_valid,
    input wire out_ready,
    output wire idle,
    output wire key_lock,
    output wire cipher_request,
    output wire [127:0] cipher_key,
    output wire [63:0] cipher_block,
    input wire cipher_grant, external_done,
    input wire [63:0] external_result
);
    localparam ACCEPT=0,HEADER=1,VERSION=2,FIRST=3,SECOND=4,
        START=5,WAIT=6,HIGH=7,LOW=8,KEYWAIT=9;
    reg [3:0] state;
    reg [Fw-1:0] header;
    reg [127:0] packet_key;
    reg block_half;
    wire [127:0] active_key=EXTERNAL_CIPHER?key:packet_key;
    reg [31:0] packet_version,first;
    reg [63:0] block;
    reg final_block,pad_next;
    wire cipher_done,cipher_busy;
    wire [63:0] cipher;
    assign cipher_request=state==START;
    assign cipher_key=block_half?{active_key[63:0],active_key[127:64]}:active_key;
    assign cipher_block=block;
    generate if(EXTERNAL_CIPHER) begin: shared_cipher
        assign cipher_done=external_done;
        assign cipher=external_result;
        assign cipher_busy=1'b0;
    end else begin: local_cipher
        ni_xor_block core(.clk(clk),.reset(reset),.start(state==START),.decrypt(1'b0),
            .key(cipher_key),.block_in(block),.busy(cipher_busy),.done(cipher_done),.block_out(cipher));
    end endgenerate
    assign idle=state==ACCEPT;
    assign key_lock=state!=ACCEPT && state!=KEYWAIT;
    assign in_ready=(state==ACCEPT || state==FIRST || state==SECOND);
    assign out_valid=(state==HEADER || state==VERSION || state==HIGH || state==LOW);
    always @* begin
        out_flit=header;
        if(state!=HEADER) begin
            out_flit[Fw-1:Fw-2]=(state==LOW && final_block)?2'b01:2'b00;
            case(state)
            VERSION:out_flit[31:0]=packet_version;
            HIGH:out_flit[31:0]=cipher[63:32];
            default:out_flit[31:0]=cipher[31:0];
            endcase
        end
    end
    always @(posedge clk or posedge reset) begin
        if(reset) begin block_half<=0;state<=ACCEPT;header<=0;packet_key<=0;packet_version<=0;
            first<=0;block<=0;final_block<=0;pad_next<=0;end
        else case(state)
        ACCEPT:if(in_valid) begin
            block_half<=0;
            header<=in_flit;
            final_block<=0;pad_next<=0;state<=KEYWAIT;
        end
        KEYWAIT:if(key_ready) begin packet_key<=key;packet_version<=version;state<=HEADER;end
        HEADER:if(out_ready) state<=VERSION;
        VERSION:if(out_ready) state<=FIRST;
        FIRST:if(in_valid) begin
            first<=in_flit[31:0];
            if(in_flit[Fw-2]) begin
                block<={in_flit[31:0],32'h80000000};final_block<=1;state<=START;
            end else state<=SECOND;
        end
        SECOND:if(in_valid) begin
            block<={first,in_flit[31:0]};pad_next<=in_flit[Fw-2];
            final_block<=0;state<=START;
        end
        START:if(!EXTERNAL_CIPHER || cipher_grant) begin
            block_half<=~block_half;state<=WAIT;
        end
        WAIT:if(cipher_done) state<=HIGH;
        HIGH:if(out_ready) state<=LOW;
        LOW:if(out_ready) begin
            if(final_block) state<=ACCEPT;
            else if(pad_next) begin
                block<=64'h8000000000000000;final_block<=1;pad_next<=0;state<=START;
            end else state<=FIRST;
        end
        default:state<=ACCEPT;
        endcase
    end
endmodule

module ni_multipath_xor_rx_stream #(
    parameter V=2,Fw=34+V,EXTERNAL_CIPHER=0
)(
    input wire clk,reset,
    input wire [127:0] key,
    input wire key_ready,
    input wire key_valid,
    output wire [31:0] version,
    input wire [Fw-1:0] in_flit,
    input wire in_valid,
    output wire in_ready,
    output reg [Fw-1:0] out_flit,
    output wire out_valid,
    input wire out_ready,
    output reg error,
    output wire idle,
    output wire key_lock,
    output wire cipher_request,
    output wire [127:0] cipher_key,
    output wire [63:0] cipher_block,
    input wire cipher_grant, external_done,
    input wire [63:0] external_result
);
    localparam ACCEPT=0,VERSION=1,HEADER=2,HIGH=3,LOW=4,START=5,WAIT=6,OUTPUT=7,DROP=8;
    reg [3:0] state;
    reg [Fw-1:0] header;
    reg [127:0] packet_key;
    reg block_half;
    wire [127:0] active_key=EXTERNAL_CIPHER?key:packet_key;
    reg [63:0] block,previous;
    reg previous_valid,final_block,output_final;
    reg [31:0] words[0:2];
    reg [1:0] word_count,index;
    wire cipher_done,cipher_busy;
    wire [63:0] plain;
    assign cipher_request=state==START;
    assign cipher_key=block_half?{active_key[63:0],active_key[127:64]}:active_key;
    assign cipher_block=block;
    generate if(EXTERNAL_CIPHER) begin: shared_cipher
        assign cipher_done=external_done;
        assign plain=external_result;
        assign cipher_busy=1'b0;
    end else begin: local_cipher
        ni_xor_block core(.clk(clk),.reset(reset),.start(state==START),.decrypt(1'b1),
            .key(cipher_key),.block_in(block),.busy(cipher_busy),.done(cipher_done),.block_out(plain));
    end endgenerate
    assign idle=state==ACCEPT;
    assign key_lock=state!=ACCEPT && state!=VERSION && state!=DROP;
    // VERSION is presented directly while the version flit is at the queue head.
    assign version=(state==VERSION)?in_flit[31:0]:0;
    assign in_ready=(state==ACCEPT || (state==VERSION && key_ready) || state==HIGH || state==LOW || state==DROP);
    assign out_valid=(state==HEADER || state==OUTPUT);
    always @* begin
        out_flit=header;
        if(state==OUTPUT) begin
            out_flit[Fw-1:Fw-2]=(output_final && index==word_count-1)?2'b01:2'b00;
            out_flit[31:0]=words[index];
        end
    end
    always @(posedge clk or posedge reset) begin
        if(reset) begin block_half<=0;state<=ACCEPT;header<=0;packet_key<=0;block<=0;previous<=0;
            previous_valid<=0;final_block<=0;output_final<=0;word_count<=0;index<=0;error<=0;
            for(integer j=0;j<3;j=j+1) words[j]<=0;end
        else case(state)
        ACCEPT:if(in_valid) begin
            block_half<=0;
            header<=in_flit;previous_valid<=0;state<=VERSION;
            if(!in_flit[Fw-1] || in_flit[Fw-2]) begin error<=1;state<=DROP;end
        end
        VERSION:if(in_valid && key_ready) begin
            packet_key<=key;state<=HEADER;
            if(!key_valid || in_flit[Fw-1] || in_flit[Fw-2]) begin
                error<=1;state<=in_flit[Fw-2]?ACCEPT:DROP;
            end
        end
        HEADER:if(out_ready) state<=HIGH;
        HIGH:if(in_valid) begin
            block[63:32]<=in_flit[31:0];state<=LOW;
            if(in_flit[Fw-1] || in_flit[Fw-2]) begin error<=1;state<=ACCEPT;end
        end
        LOW:if(in_valid) begin
            block[31:0]<=in_flit[31:0];final_block<=in_flit[Fw-2];state<=START;
            if(in_flit[Fw-1]) begin error<=1;state<=DROP;end
        end
        START:if(!EXTERNAL_CIPHER || cipher_grant) begin
            block_half<=~block_half;state<=WAIT;
        end
        WAIT:if(cipher_done) begin
            index<=0;output_final<=final_block;
            if(!final_block) begin
                previous<=plain;previous_valid<=1;
                if(previous_valid) begin
                    words[0]<=previous[63:32];words[1]<=previous[31:0];
                    word_count<=2;state<=OUTPUT;
                end else state<=HIGH;
            end else begin
                state<=OUTPUT;
                if(plain[31:0]==32'h80000000) begin
                    if(previous_valid) begin
                        words[0]<=previous[63:32];words[1]<=previous[31:0];
                        words[2]<=plain[63:32];word_count<=3;
                    end else begin words[0]<=plain[63:32];word_count<=1;end
                end else if(plain==64'h8000000000000000 && previous_valid) begin
                    words[0]<=previous[63:32];words[1]<=previous[31:0];word_count<=2;
                end else begin error<=1;state<=ACCEPT;end
            end
        end
        OUTPUT:if(out_ready) begin
            if(index==word_count-1) state<=output_final?ACCEPT:HIGH;
            else index<=index+1'b1;
        end
        DROP:if(in_valid && in_flit[Fw-2]) state<=ACCEPT;
        default:state<=ACCEPT;
        endcase
    end
endmodule
