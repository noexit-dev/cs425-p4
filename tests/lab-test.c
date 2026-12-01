#include "../src/lab.h"
#include "harness/unity.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CAPACITY 300000

static uint8_t capture[CAPACITY];
static size_t capture_length;
static uint32_t record_number;

static void put16le(uint8_t * p, uint16_t value)
{
    p[0] = (uint8_t) value;
    p[1] = (uint8_t) (value >> 8);
}

static void put32le(uint8_t * p, uint32_t value)
{
    p[0] = (uint8_t) value;
    p[1] = (uint8_t) (value >> 8);
    p[2] = (uint8_t) (value >> 16);
    p[3] = (uint8_t) (value >> 24);
}

static void put16be(uint8_t * p, uint16_t value)
{
    p[0] = (uint8_t) (value >> 8);
    p[1] = (uint8_t) value;
}

static void make_pcap(void)
{
    memset(capture, 0, sizeof capture);
    capture[0] = 0xd4;
    capture[1] = 0xc3;
    capture[2] = 0xb2;
    capture[3] = 0xa1;
    put16le(capture + 4, 2);
    put16le(capture + 6, 4);
    put32le(capture + 16, 65535);
    put32le(capture + 20, 1);
    capture_length = 24;
    record_number = 0;
}

static void append_record(const uint8_t * frame, size_t length, uint32_t original)
{
    uint8_t        *record = capture + capture_length;
    put32le(record, 1);
    put32le(record + 4, record_number * 1000);
    put32le(record + 8, (uint32_t) length);
    put32le(record + 12, original);
    memcpy(record + 16, frame, length);
    capture_length += 16 + length;
    record_number++;
}

static uint16_t checksum(const uint8_t * data, size_t length){
    return internet_checksum(data, length);
}

static void make_ipv4(uint8_t * frame, uint8_t protocol, uint16_t total_length,
                      uint16_t flags_offset)
{
    uint8_t        *ip = frame + 14;
    memset(frame, 0, 128);
    frame[12] = 0x08;
    frame[13] = 0x00;
    ip[0] = 0x45;
    put16be(ip + 2, total_length);
    put16be(ip + 6, flags_offset);
    ip[8] = 64;
    ip[9] = protocol;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 10;
    ip[19] = 2;
    put16be(ip + 10, checksum(ip, 20));
}

static size_t make_udp(uint8_t * frame, uint16_t source_port,
                       uint16_t destination_port, int with_payload){
    size_t          udp_length = with_payload ? 9 : 8;
    make_ipv4(frame, 17, (uint16_t) (20 + udp_length), 0);
    uint8_t        *udp = frame + 34;
    put16be(udp, source_port);
    put16be(udp + 2, destination_port);
    put16be(udp + 4, (uint16_t) udp_length);
    put16be(udp + 6, 0);
    if (with_payload)
        udp[8] = 0x41;
    return 14 + 20 + udp_length;
}

static size_t make_tcp(uint8_t * frame, int reverse){
    make_ipv4(frame, 6, 40, 0);
    uint8_t        *ip = frame + 14;
    uint8_t        *tcp = frame + 34;
    if (reverse) {
        ip[12] = 10;
        ip[15] = 2;
        ip[16] = 10;
        ip[19] = 1;
        put16be(tcp, 80);
        put16be(tcp + 2, 5000);
    } else {
        put16be(tcp, 5000);
        put16be(tcp + 2, 80);
    }
    tcp[7] = 1;
    tcp[12] = 0x50;
    tcp[13] = reverse ? 0x12 : 0x02;
    put16be(tcp + 14, 1024);
    put16be(ip + 10, 0);
    put16be(ip + 10, checksum(ip, 20));
    return 54;
}

static size_t read_stream(FILE * stream, char *buffer, size_t capacity){
    rewind(stream);
    size_t          count = fread(buffer, 1, capacity - 1, stream);
    buffer[count] = '\0';
    return count;
}

static void test_pcap_reader_little_and_big_endian(void)
{
    uint8_t         bytes[41] = {0};
    PcapReader      reader;
    PcapRecord      record;
    const char     *error = NULL;

    make_pcap();
    capture[24] = 1;
    capture[28] = 2;
    put32le(capture + 32, 1);
    put32le(capture + 36, 1);
    capture[40] = 0xaa;
    pcap_reader_init(&reader, capture, sizeof bytes);
    TEST_ASSERT_TRUE(reader.valid);
    TEST_ASSERT_EQUAL_INT(1, pcap_reader_next(&reader, &record, &error));
    TEST_ASSERT_EQUAL_UINT32(1, record.seconds);
    TEST_ASSERT_EQUAL_UINT32(2, record.microseconds);
    TEST_ASSERT_EQUAL_UINT32(1, record.original_len);
    TEST_ASSERT_EQUAL_UINT8(0xaa, record.data[0]);
    TEST_ASSERT_EQUAL_INT(0, pcap_reader_next(&reader, &record, &error));

    memset(bytes, 0, sizeof bytes);
    bytes[0] = 0xa1;
    bytes[1] = 0xb2;
    bytes[2] = 0xc3;
    bytes[3] = 0xd4;
    bytes[5] = 2;
    bytes[7] = 4;
    bytes[23] = 1;
    bytes[27] = 1;
    bytes[31] = 1;
    bytes[35] = 1;
    bytes[39] = 1;
    bytes[40] = 0xbb;
    pcap_reader_init(&reader, bytes, sizeof bytes);
    TEST_ASSERT_TRUE(reader.valid);
    TEST_ASSERT_FALSE(reader.little_endian);
    TEST_ASSERT_EQUAL_INT(1, pcap_reader_next(&reader, &record, &error));
    TEST_ASSERT_EQUAL_UINT32(1, record.seconds);
    TEST_ASSERT_EQUAL_UINT8(0xbb, record.data[0]);
}

static void test_pcap_reader_rejects_bad_and_truncated_inputs(void)
{
    PcapReader      reader;
    PcapRecord      record;
    const char     *error = NULL;
    uint8_t         bytes[64];

    pcap_reader_init(&reader, NULL, 0);
    TEST_ASSERT_FALSE(reader.valid);
    TEST_ASSERT_EQUAL_INT(-1, pcap_reader_next(&reader, &record, &error));
    TEST_ASSERT_NOT_NULL(error);

    make_pcap();
    pcap_reader_init(&reader, capture, 7);
    TEST_ASSERT_FALSE(reader.valid);
    pcap_reader_init(&reader, capture, 24);
    TEST_ASSERT_EQUAL_INT(0, pcap_reader_next(&reader, &record, NULL));

    memcpy(bytes, capture, 24);
    bytes[0] = 0;
    pcap_reader_init(&reader, bytes, 24);
    TEST_ASSERT_FALSE(reader.valid);
    memcpy(bytes, capture, 24);
    put16le(bytes + 4, 3);
    pcap_reader_init(&reader, bytes, 24);
    TEST_ASSERT_FALSE(reader.valid);
    memcpy(bytes, capture, 24);
    put32le(bytes + 20, 101);
    pcap_reader_init(&reader, bytes, 24);
    TEST_ASSERT_FALSE(reader.valid);

    memcpy(bytes, capture, 24);
    memset(bytes + 24, 0, 5);
    pcap_reader_init(&reader, bytes, 29);
    TEST_ASSERT_EQUAL_INT(-1, pcap_reader_next(&reader, &record, &error));
    TEST_ASSERT_EQUAL_STRING("truncated record header", error);

    memset(bytes + 24, 0, 16);
    put32le(bytes + 32, 2);
    put32le(bytes + 36, 1);
    pcap_reader_init(&reader, bytes, 40);
    TEST_ASSERT_EQUAL_INT(-1, pcap_reader_next(&reader, &record, &error));
    TEST_ASSERT_EQUAL_STRING("captured length exceeds original length", error);

    put32le(bytes + 32, 3);
    put32le(bytes + 36, 3);
    pcap_reader_init(&reader, bytes, 40);
    TEST_ASSERT_EQUAL_INT(-1, pcap_reader_next(&reader, &record, &error));
    TEST_ASSERT_EQUAL_STRING("truncated record data", error);
}

static void test_header_parsers_and_formatters(void)
{
    uint8_t         ethernet[14] = {0};
    uint8_t         arp[28] = {0};
    uint8_t         ip[40] = {0};
    uint8_t         tcp[24] = {0};
    uint8_t         udp[9] = {0};
    EthernetHeader  eth;
    ArpHeader       ar;
    IPv4Header      ipv4;
    TcpHeader       th;
    UdpHeader       uh;
    char            text[32];

    ethernet[0] = 1;
    ethernet[6] = 2;
    ethernet[12] = 8;
    TEST_ASSERT_FALSE(parse_ethernet(NULL, 14, &eth));
    TEST_ASSERT_FALSE(parse_ethernet(ethernet, 14, NULL));
    TEST_ASSERT_FALSE(parse_ethernet(ethernet, 13, &eth));
    TEST_ASSERT_TRUE(parse_ethernet(ethernet, sizeof ethernet, &eth));
    TEST_ASSERT_EQUAL_UINT8(1, eth.destination[0]);
    TEST_ASSERT_EQUAL_UINT8(2, eth.source[0]);
    TEST_ASSERT_EQUAL_UINT16(0x0800, eth.type);

    put16be(arp, 1);
    put16be(arp + 2, 0x0800);
    arp[4] = 6;
    arp[5] = 4;
    put16be(arp + 6, 2);
    arp[14] = 10;
    TEST_ASSERT_FALSE(parse_arp(NULL, 28, &ar));
    TEST_ASSERT_FALSE(parse_arp(arp, 28, NULL));
    TEST_ASSERT_FALSE(parse_arp(arp, 27, &ar));
    arp[1] = 2;
    TEST_ASSERT_FALSE(parse_arp(arp, 28, &ar));
    arp[1] = 1;
    arp[3] = 1;
    TEST_ASSERT_FALSE(parse_arp(arp, 28, &ar));
    put16be(arp + 2, 0x0800);
    arp[4] = 5;
    TEST_ASSERT_FALSE(parse_arp(arp, 28, &ar));
    arp[4] = 6;
    arp[5] = 3;
    TEST_ASSERT_FALSE(parse_arp(arp, 28, &ar));
    arp[5] = 4;
    TEST_ASSERT_TRUE(parse_arp(arp, 28, &ar));
    TEST_ASSERT_EQUAL_UINT16(2, ar.operation);

    ip[0] = 0x45;
    put16be(ip + 2, 20);
    ip[9] = 17;
    ip[12] = 1;
    TEST_ASSERT_FALSE(parse_ipv4(NULL, 20, &ipv4));
    TEST_ASSERT_FALSE(parse_ipv4(ip, 20, NULL));
    TEST_ASSERT_FALSE(parse_ipv4(ip, 19, &ipv4));
    ip[0] = 0x65;
    TEST_ASSERT_FALSE(parse_ipv4(ip, 20, &ipv4));
    ip[0] = 0x44;
    TEST_ASSERT_FALSE(parse_ipv4(ip, 20, &ipv4));
    ip[0] = 0x4f;
    TEST_ASSERT_FALSE(parse_ipv4(ip, 20, &ipv4));
    ip[0] = 0x45;
    put16be(ip + 2, 19);
    TEST_ASSERT_FALSE(parse_ipv4(ip, 20, &ipv4));
    put16be(ip + 2, 20);
    TEST_ASSERT_TRUE(parse_ipv4(ip, sizeof ip, &ipv4));
    TEST_ASSERT_EQUAL_UINT8(20, ipv4.ihl);
    ip[0] = 0x46;
    put16be(ip + 2, 24);
    TEST_ASSERT_TRUE(parse_ipv4(ip, sizeof ip, &ipv4));
    TEST_ASSERT_EQUAL_UINT8(24, ipv4.ihl);

    tcp[12] = 0x50;
    put16be(tcp, 123);
    put16be(tcp + 2, 456);
    TEST_ASSERT_FALSE(parse_tcp(NULL, 20, &th));
    TEST_ASSERT_FALSE(parse_tcp(tcp, 20, NULL));
    TEST_ASSERT_FALSE(parse_tcp(tcp, 19, &th));
    tcp[12] = 0x40;
    TEST_ASSERT_FALSE(parse_tcp(tcp, 24, &th));
    tcp[12] = 0x60;
    TEST_ASSERT_FALSE(parse_tcp(tcp, 20, &th));
    tcp[12] = 0x50;
    TEST_ASSERT_TRUE(parse_tcp(tcp, sizeof tcp, &th));
    TEST_ASSERT_EQUAL_UINT16(123, th.source_port);

    put16be(udp, 111);
    put16be(udp + 2, 222);
    put16be(udp + 4, 8);
    TEST_ASSERT_FALSE(parse_udp(NULL, 8, &uh));
    TEST_ASSERT_FALSE(parse_udp(udp, 8, NULL));
    TEST_ASSERT_FALSE(parse_udp(udp, 7, &uh));
    put16be(udp + 4, 7);
    TEST_ASSERT_FALSE(parse_udp(udp, 9, &uh));
    put16be(udp + 4, 10);
    TEST_ASSERT_FALSE(parse_udp(udp, 9, &uh));
    put16be(udp + 4, 8);
    TEST_ASSERT_TRUE(parse_udp(udp, 9, &uh));
    TEST_ASSERT_EQUAL_UINT16(111, uh.source_port);

    format_ipv4((uint8_t[]) {
        192, 168, 1, 2
    }, text, sizeof text);
    TEST_ASSERT_EQUAL_STRING("192.168.1.2", text);
    format_ipv4((uint8_t[]) {
        1, 2, 3, 4
    }, NULL, sizeof text);
    format_ipv4((uint8_t[]) {
        1, 2, 3, 4
    }, text, 0);
    format_mac((uint8_t[]) {
        0, 1, 2, 3, 4, 255
    }, text, sizeof text);
    TEST_ASSERT_EQUAL_STRING("00:01:02:03:04:ff", text);
    format_mac((uint8_t[]) {
        0, 1, 2, 3, 4, 5
    }, NULL, sizeof text);
    format_mac((uint8_t[]) {
        0, 1, 2, 3, 4, 5
    }, text, 0);
    format_tcp_flags(0xff, text, sizeof text);
    TEST_ASSERT_EQUAL_STRING("FSRPUEW.", text);
    format_tcp_flags(0, text, sizeof text);
    TEST_ASSERT_EQUAL_STRING("", text);
    format_tcp_flags(0xff, NULL, sizeof text);
    format_tcp_flags(0xff, text, 0);
    format_tcp_flags(0xff, text, 2);
    TEST_ASSERT_EQUAL_STRING("F", text);

    TEST_ASSERT_EQUAL_UINT16(0xffff, checksum((uint8_t[]) {
        0
    }, 0));
    TEST_ASSERT_EQUAL_UINT16(0xfbfd, checksum((uint8_t[]) {
        1, 2, 3
    }, 3));
    TEST_ASSERT_EQUAL_UINT16(0x00ff, checksum((uint8_t[]) {
        0xff, 0xff, 0xff
    }, 3));
    TEST_ASSERT_EQUAL_UINT16(0, checksum((uint8_t[]) {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    }, 6));
}

static void test_reports_frames_flows_and_checksums(void)
{
    uint8_t         frame[128];
    size_t          length;
    FILE           *output = tmpfile();
    FILE           *errors = tmpfile();
    char            report[CAPACITY];

    TEST_ASSERT_NOT_NULL(output);
    TEST_ASSERT_NOT_NULL(errors);
    make_pcap();

    append_record((uint8_t[]) {
        0
    }, 1, 1);
    memset(frame, 0, sizeof frame);
    frame[12] = 8;
    frame[13] = 6;
    append_record(frame, 14, 14);

    memset(frame, 0, sizeof frame);
    frame[12] = 8;
    frame[13] = 6;
    put16be(frame + 14, 1);
    put16be(frame + 16, 0x0800);
    frame[18] = 6;
    frame[19] = 4;
    put16be(frame + 20, 1);
    frame[28] = 10;
    frame[31] = 1;
    frame[38] = 10;
    frame[41] = 2;
    append_record(frame, 42, 42);
    put16be(frame + 20, 2);
    append_record(frame, 42, 42);
    put16be(frame + 20, 3);
    append_record(frame, 42, 42);

    memset(frame, 0, sizeof frame);
    frame[12] = 0x88;
    frame[13] = 0xb5;
    append_record(frame, 14, 14);

    make_ipv4(frame, 1, 20, 0);
    frame[14 + 10] ^= 1;
    append_record(frame, 34, 34);
    make_ipv4(frame, 17, 20, 0x2000);
    append_record(frame, 34, 34);
    make_ipv4(frame, 17, 20, 1);
    append_record(frame, 34, 34);

    make_ipv4(frame, 99, 20, 0);
    append_record(frame, 34, 34);
    make_ipv4(frame, 99, 20, 0);
    frame[14] = 0x65;
    append_record(frame, 34, 34);
    make_ipv4(frame, 99, 40, 0);
    append_record(frame, 34, 34);
    length = make_tcp(frame, 0);
    frame[14 + 20 + 12] = 0x40;
    append_record(frame, length, (uint32_t) length);
    length = make_tcp(frame, 0);
    frame[14 + 20 + 12] = 0x60;
    append_record(frame, length, (uint32_t) length);
    length = make_tcp(frame, 0);
    append_record(frame, length, (uint32_t) length);
    length = make_tcp(frame, 1);
    append_record(frame, length, (uint32_t) length);
    length = make_tcp(frame, 0);
    frame[14 + 2] = 0;
    frame[14 + 3] = 41;
    frame[14 + 10] = 0;
    frame[14 + 11] = 0;
    put16be(frame + 14 + 10, checksum(frame + 14, 20));
    frame[54] = 0xff;
    append_record(frame, 55, 55);
    length = make_tcp(frame, 0);
    frame[14 + 2] = 0;
    frame[14 + 3] = 41;
    frame[14 + 10] = 0;
    frame[14 + 11] = 0;
    put16be(frame + 14 + 10, checksum(frame + 14, 20));
    append_record(frame, length, 60);

    length = make_udp(frame, 5000, 6000, 0);
    put16be(frame + 38, 7);
    put16be(frame + 14 + 10, 0);
    put16be(frame + 24, checksum(frame + 14, 20));
    append_record(frame, length, (uint32_t) length);
    length = make_udp(frame, 5000, 6000, 1);
    append_record(frame, length, (uint32_t) length);
    length = make_udp(frame, 5000, 6000, 1);
    put16be(frame + 40, 0xffff);
    append_record(frame, length, (uint32_t) length);
    length = make_udp(frame, 5000, 6000, 0);
    memmove(frame + 38, frame + 34, 8);
    memset(frame + 34, 0, 4);
    frame[14] = 0x46;
    put16be(frame + 16, 32);
    put16be(frame + 24, 0);
    put16be(frame + 24, checksum(frame + 14, 24));
    append_record(frame, 46, 46);
    length = make_udp(frame, 5000, 6000, 0);
    put16be(frame + 14 + 2, 40);
    put16be(frame + 14 + 10, 0);
    put16be(frame + 14 + 10, checksum(frame + 14, 20));
    put16be(frame + 38, 20);
    put16be(frame + 40, 0xffff);
    append_record(frame, 42, 60);

    TEST_ASSERT_EQUAL_INT(0, report_capture(capture, capture_length, 0, output, errors));
    read_stream(output, report, sizeof report);
    TEST_ASSERT_NOT_NULL(strstr(report, "malformed Ethernet"));
    TEST_ASSERT_NOT_NULL(strstr(report, "malformed ARP"));
    TEST_ASSERT_NOT_NULL(strstr(report, "ARP request who-has 10.0.0.2 tell 10.0.0.1"));
    TEST_ASSERT_NOT_NULL(strstr(report, "ARP reply 10.0.0.1 is-at 00:00:00:00:00:00"));
    TEST_ASSERT_NOT_NULL(strstr(report, "ARP op=3"));
    TEST_ASSERT_NOT_NULL(strstr(report, "Ethernet type=0x88b5"));
    TEST_ASSERT_NOT_NULL(strstr(report, "bad-header-cksum"));
    TEST_ASSERT_NOT_NULL(strstr(report, "fragment"));
    TEST_ASSERT_NOT_NULL(strstr(report, "proto=99"));
    TEST_ASSERT_NOT_NULL(strstr(report, "malformed TCP"));
    TEST_ASSERT_NOT_NULL(strstr(report, "malformed UDP"));
    TEST_ASSERT_NOT_NULL(strstr(report, "cksum=bad"));
    TEST_ASSERT_NOT_NULL(strstr(report, "cksum=partial"));
    TEST_ASSERT_NOT_NULL(strstr(report, "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=4"));
    TEST_ASSERT_NOT_NULL(strstr(report, "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=4"));
    fclose(output);
    fclose(errors);
}

static void test_report_errors_and_summary_mode(void)
{
    FILE           *output = tmpfile();
    FILE           *errors = tmpfile();
    char            text[256];
    uint8_t         invalid[32] = {0};

    TEST_ASSERT_EQUAL_INT(2, report_capture(NULL, 0, 0, output, errors));
    read_stream(errors, text, sizeof text);
    TEST_ASSERT_EQUAL_STRING("file header is truncated\n", text);
    TEST_ASSERT_EQUAL_INT(2, report_capture(invalid, sizeof invalid, 0, output, errors));
    invalid[0] = 0x0a;
    invalid[1] = 0x0d;
    invalid[2] = 0x0d;
    invalid[3] = 0x0a;
    TEST_ASSERT_EQUAL_INT(2, report_capture(invalid, sizeof invalid, 0, output, errors));

    make_pcap();
    capture_length = 29;
    TEST_ASSERT_EQUAL_INT(2, report_capture(capture, capture_length, 0, output, errors));
    read_stream(errors, text, sizeof text);
    TEST_ASSERT_NOT_NULL(strstr(text, "truncated record header at frame 1\n"));

    make_pcap();
    uint8_t         udp_frame[128];
    size_t          length = make_udp(udp_frame, 1, 2, 0);
    append_record(udp_frame, length, (uint32_t) length);
    output = tmpfile();
    TEST_ASSERT_EQUAL_INT(0, report_capture(capture, capture_length, 1, output, errors));
    read_stream(output, text, sizeof text);
    TEST_ASSERT_NOT_NULL(strstr(text, "UDP 10.0.0.1:1 <> 10.0.0.2:2 packets=1"));
    TEST_ASSERT_NULL(strstr(text, "1 0.000000"));
    TEST_ASSERT_EQUAL_INT(2, report_capture(capture, capture_length, 0, NULL, errors));

    make_pcap();
    length = make_udp(udp_frame, 1, 2, 0);
    append_record(udp_frame, length, (uint32_t)length);
    memset(capture + capture_length, 0, 5);
    capture_length += 5;
    TEST_ASSERT_EQUAL_INT(2, report_capture(capture, capture_length, 1, output, errors));
    read_stream(errors, text, sizeof text);
    TEST_ASSERT_NOT_NULL(strstr(text, "truncated record header at frame 2"));
    fclose(output);
    fclose(errors);
}

static void test_flow_table_capacity(void)
{
    uint8_t frame[128];
    FILE *output = tmpfile();
    FILE *errors = tmpfile();

    make_pcap();
    for (uint32_t port = 1; port <= 4097; port++) {
        size_t length = make_udp(frame, (uint16_t)port, 6000, 0);
        append_record(frame, length, (uint32_t)length);
    }
    TEST_ASSERT_EQUAL_INT(0, report_capture(capture, capture_length, 1, output, errors));
    fclose(output);
    fclose(errors);
}

void setUp(void)
{
}
void tearDown(void)
{
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_pcap_reader_little_and_big_endian);
    RUN_TEST(test_pcap_reader_rejects_bad_and_truncated_inputs);
    RUN_TEST(test_header_parsers_and_formatters);
    RUN_TEST(test_reports_frames_flows_and_checksums);
    RUN_TEST(test_report_errors_and_summary_mode);
    RUN_TEST(test_flow_table_capacity);
    return UNITY_END();
}
