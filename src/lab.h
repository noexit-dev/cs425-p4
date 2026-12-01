#ifndef LAB_H
#define LAB_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    const uint8_t *data;
    size_t captured_len;
    uint32_t original_len;
    uint32_t seconds;
    uint32_t microseconds;
} PcapRecord;

typedef struct {
    const uint8_t *data;
    size_t length;
    size_t offset;
    int little_endian;
    int valid;
} PcapReader;

typedef struct {
    uint8_t destination[6];
    uint8_t source[6];
    uint16_t type;
} EthernetHeader;

typedef struct {
    uint16_t operation;
    uint8_t sender_mac[6];
    uint8_t target_mac[6];
    uint8_t sender_ip[4];
    uint8_t target_ip[4];
} ArpHeader;

typedef struct {
    uint8_t ihl;
    uint8_t protocol;
    uint8_t source[4];
    uint8_t destination[4];
    uint16_t total_length;
    uint16_t flags_offset;
} IPv4Header;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t window;
    uint32_t sequence;
    uint32_t acknowledgement;
    uint8_t header_length;
    uint8_t flags;
    uint16_t checksum;
} TcpHeader;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t length;
    uint16_t checksum;
} UdpHeader;

void pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length);
int pcap_reader_next(PcapReader *reader, PcapRecord *record, const char **error);
int parse_ethernet(const uint8_t *data, size_t length, EthernetHeader *header);
int parse_arp(const uint8_t *data, size_t length, ArpHeader *header);
int parse_ipv4(const uint8_t *data, size_t length, IPv4Header *header);
int parse_tcp(const uint8_t *data, size_t length, TcpHeader *header);
int parse_udp(const uint8_t *data, size_t length, UdpHeader *header);
uint16_t internet_checksum(const uint8_t *data, size_t length);
void format_ipv4(const uint8_t address[4], char *output, size_t capacity);
void format_mac(const uint8_t address[6], char *output, size_t capacity);
void format_tcp_flags(uint8_t flags, char *output, size_t capacity);
int report_capture(const uint8_t *data, size_t length, int summary_only,
                   FILE *output, FILE *errors);

#endif
