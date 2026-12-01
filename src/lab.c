#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static uint16_t u16(const uint8_t *p, int little_endian)
{
    if (little_endian)
        return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static uint32_t u32(const uint8_t *p, int little_endian)
{
    if (little_endian) {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint16_t be16(const uint8_t *p)
{
    return u16(p, 0);
}
static uint32_t be32(const uint8_t *p)
{
    return u32(p, 0);
}

void
pcap_reader_init(PcapReader * r, const uint8_t * data, size_t length)
{
    r->data = data;
    r->length = length;
    r->offset = 24;
    r->little_endian = 0;
    r->valid = 0;
    if (!data || length < 24)
        return;
    if (data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1)
        r->little_endian = 1;
    else if (data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4)
        r->little_endian = 0;
    else
        return;
    if (u16(data + 4, r->little_endian) != 2 || u32(data + 20, r->little_endian) != 1)
        return;
    r->valid = 1;
}
int
pcap_reader_next(PcapReader * r, PcapRecord * record, const char **error)
{
    if (error)
        *error = NULL;
    if (!r || !r->valid) {
        if (error)
            *error = "invalid pcap header";
        return -1;
    }
    if (r->offset == r->length)
        return 0;
    if (r->offset > r->length || r->length - r->offset < 16) {
        if (error)
            *error = "truncated record header";
        return -1;
    }
    const           uint8_t *h = r->data + r->offset;
    uint32_t        cap = u32(h + 8, r->little_endian), orig = u32(h + 12, r->little_endian);
    if (cap > orig) {
        if (error)
            *error = "captured length exceeds original length";
        return -1;
    }
    if ((size_t) cap > r->length - r->offset - 16) {
        if (error)
            *error = "truncated record data";
        return -1;
    }
    record->seconds = u32(h, r->little_endian);
    record->microseconds = u32(h + 4, r->little_endian);
    record->captured_len = (size_t) cap;
    record->original_len = orig;
    record->data = h + 16;
    r->offset += 16 + (size_t) cap;
    return 1;
}
int parse_ethernet(const uint8_t * d, size_t n, EthernetHeader * h)
{
    if (!d || !h || n < 14)
        return 0;
    memcpy(h->destination, d, 6);
    memcpy(h->source, d + 6, 6);
    h->type = be16(d + 12);
    return 1;
}
int parse_arp(const uint8_t * d, size_t n, ArpHeader * h)
{
    if (!d || !h || n < 28 || be16(d) != 1 || be16(d + 2) != 0x0800 || d[4] != 6 || d[5] != 4)
        return 0;
    h->operation = be16(d + 6);
    memcpy(h->sender_mac, d + 8, 6);
    memcpy(h->sender_ip, d + 14, 4);
    memcpy(h->target_mac, d + 18, 6);
    memcpy(h->target_ip, d + 24, 4);
    return 1;
}
int parse_ipv4(const uint8_t * d, size_t n, IPv4Header * h)
{
    if (!d || !h || n < 20 || (d[0] >> 4) != 4 || (d[0] & 15) < 5)
        return 0;
    size_t          ihl = (size_t) (d[0] & 15) * 4;
    if (ihl > n)
        return 0;
    uint16_t        total = be16(d + 2);
    if (total < ihl)
        return 0;
    h->ihl = (uint8_t) ihl;
    h->protocol = d[9];
    memcpy(h->source, d + 12, 4);
    memcpy(h->destination, d + 16, 4);
    h->total_length = total;
    h->flags_offset = be16(d + 6);
    return 1;
}
int parse_tcp(const uint8_t * d, size_t n, TcpHeader * h)
{
    if (!d || !h || n < 20 || (d[12] >> 4) < 5)
        return 0;
    size_t          len = (size_t) (d[12] >> 4) * 4;
    if (len > n)
        return 0;
    h->source_port = be16(d);
    h->destination_port = be16(d + 2);
    h->sequence = be32(d + 4);
    h->acknowledgement = be32(d + 8);
    h->header_length = (uint8_t) len;
    h->flags = d[13];
    h->window = be16(d + 14);
    h->checksum = be16(d + 16);
    return 1;
}
int parse_udp(const uint8_t * d, size_t n, UdpHeader * h)
{
    if (!d || !h || n < 8)
        return 0;
    h->source_port = be16(d);
    h->destination_port = be16(d + 2);
    h->length = be16(d + 4);
    h->checksum = be16(d + 6);
    return h->length >= 8 && h->length <= n;
}
uint16_t internet_checksum(const uint8_t * d, size_t n)
{
    uint32_t        sum = 0;
    while (n >= 2) {
        sum += ((uint32_t) d[0] << 8) | d[1];
        d += 2;
        n -= 2;
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    if (n)
        sum += (uint32_t) d[0] << 8;
    while (sum >> 16)
        sum = (sum & 0xffffU) + (sum >> 16);
    return (uint16_t) ~ sum;
}
void format_ipv4(const uint8_t * a, char *out, size_t n)
{
    if (out && n)
        (void)snprintf(out, n, "%u.%u.%u.%u", (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3]);
}
void format_mac(const uint8_t * a, char *out, size_t n)
{
    if (out && n)
        (void)snprintf(out, n, "%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]);
}
void
format_tcp_flags(uint8_t f, char *out, size_t n)
{
    size_t          k = 0;
    if (!out || !n)
        return;
    const char      bits[] = {'F', 'S', 'R', 'P', 'U', 'E', 'W'};
    const           uint8_t masks[] = {1, 2, 4, 8, 32, 64, 128};
    for (size_t i = 0; i < 7; i++)
        if (f & masks[i]) {
            if (k + 1 < n)
                out[k++] = bits[i];
    }
    if (f & 16) {
        if (k + 1 < n)
            out[k++] = '.';
    }
    out[k] = '\0';
}

typedef struct {
    int             proto;
    uint8_t         a[4], b[4];
    uint16_t        ap, bp;
    uint64_t        packets, bytes;
} Flow;
static Flow flows[4096];
static size_t flow_count;

static int flow_matches(const Flow *flow, int protocol, const IPv4Header *ip,
                        uint16_t source_port, uint16_t destination_port)
{
    int same_direction = flow->ap == source_port && flow->bp == destination_port &&
                         memcmp(flow->a, ip->source, 4) == 0 &&
                         memcmp(flow->b, ip->destination, 4) == 0;
    int reverse_direction = flow->ap == destination_port &&
                            flow->bp == source_port &&
                            memcmp(flow->a, ip->destination, 4) == 0 &&
                            memcmp(flow->b, ip->source, 4) == 0;

    return flow->proto == protocol && (same_direction || reverse_direction);
}

static void add_flow(int proto, const IPv4Header * ip, uint16_t sp, uint16_t dp, uint32_t bytes)
{
    if (flow_count >= 4096)
        return;
    size_t          i;
    for (i = 0; i < flow_count; i++) {
        Flow           *f = &flows[i];
        if (flow_matches(f, proto, ip, sp, dp))
            break;
    }
    if (i == flow_count) {
        Flow           *f = &flows[flow_count++];
        f->proto = proto;
        memcpy(f->a, ip->source, 4);
        memcpy(f->b, ip->destination, 4);
        f->ap = sp;
        f->bp = dp;
        f->packets = f->bytes = 0;
    } flows[i].packets++;
    flows[i].bytes += bytes;
}
static uint16_t transport_sum(const uint8_t * ip, const uint8_t * seg, size_t len, uint8_t protocol){
    uint32_t        sum = 0;
    for (size_t i = 12; i < 20; i += 2)
        sum += ((uint32_t) ip[i] << 8) | ip[i + 1];
    sum += protocol;
    sum += (uint32_t) len;
    while (len >= 2) {
        sum += ((uint32_t) seg[0] << 8) | seg[1];
        seg += 2;
        len -= 2;
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    if (len)
        sum += (uint32_t) seg[0] << 8;
    while (sum >> 16)
        sum = (sum & 0xffffU) + (sum >> 16);
    return (uint16_t) sum;
}
static void iptext(const uint8_t * a, char *x)
{
    format_ipv4(a, x, 16);
}
static void frame(FILE * out, size_t number, double time, const PcapRecord * r)
{
    EthernetHeader  e;
    IPv4Header      ip;
    ArpHeader       ar;
    char            s[16], d[16], m[18];
    const           uint8_t *p = r->data;
    size_t          n = r->captured_len;
    fprintf(out, "%zu %.6f ", number, time);
    if (!parse_ethernet(p, n, &e)) {
        fputs("malformed Ethernet\n", out);
        return;
    } p += 14;
    n -= 14;
    if (e.type == 0x0806) {
        if (!parse_arp(p, n, &ar)) {
            fputs("malformed ARP\n", out);
            return;
        } iptext(ar.sender_ip, s);
        iptext(ar.target_ip, d);
        if (ar.operation == 1)
            fprintf(out, "ARP request who-has %s tell %s\n", d, s);
        else if (ar.operation == 2) {
            format_mac(ar.sender_mac, m, sizeof m);
            fprintf(out, "ARP reply %s is-at %s\n", s, m);
        } else
            fprintf(out, "ARP op=%u\n", ar.operation);
        return;
    }
    if (e.type != 0x0800) {
        fprintf(out, "Ethernet type=0x%04x\n", e.type);
        return;
    }
    if (!parse_ipv4(p, n, &ip)) {
        fputs("malformed IPv4\n", out);
        return;
    } iptext(ip.source, s);
    iptext(ip.destination, d);
    if (internet_checksum(p, (size_t) ip.ihl) != 0) {
        fprintf(out, "IPv4 %s > %s proto=%u bad-header-cksum\n", s, d, ip.protocol);
        return;
    }
    if (ip.total_length > n && r->captured_len >= r->original_len) {
        fputs("malformed IPv4\n", out);
        return;
    }
    if ((ip.flags_offset & 0x2000U) || (ip.flags_offset & 0x1fffU)) {
        fprintf(out, "IPv4 %s > %s proto=%u fragment\n", s, d, ip.protocol);
        return;
    }
    size_t          ipavail = n < ip.total_length ? n : ip.total_length;
    size_t          payload = ipavail - ip.ihl;
    const           uint8_t *seg = p + ip.ihl;
    size_t          declared = (size_t) ip.total_length - ip.ihl;
    if (ip.protocol == 6) {
        TcpHeader       t;
        if (!parse_tcp(seg, payload, &t)) {
            fputs("malformed TCP\n", out);
            return;
        }
        size_t          tcpdecl = declared;
        size_t          datalen = tcpdecl - t.header_length;
        char            flags[10], status[8];
        format_tcp_flags(t.flags, flags, sizeof flags);
        if (ip.total_length > n)
            strcpy(status, "partial");
        else
            strcpy(status, transport_sum(p, seg, declared, 6) == 0xffffU ? "ok" : "bad");
        fprintf(out,
                "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
                " win=%u len=%zu cksum=%s\n",
                s, t.source_port, d, t.destination_port, flags, t.sequence,
                t.acknowledgement, t.window, datalen, status);
        add_flow(6, &ip, t.source_port, t.destination_port, r->original_len);
        return;
    }
    if (ip.protocol == 17) {
        UdpHeader       u;
        if (payload < 8 || !parse_udp(seg, declared, &u)) {
            fputs("malformed UDP\n", out);
            return;
        }
        char            status[8];
        if (!u.checksum)
            strcpy(status, "none");
        else if (ip.total_length > n || u.length > payload)
            strcpy(status, "partial");
        else
            strcpy(status, transport_sum(p, seg, u.length, 17) == 0xffffU ? "ok" : "bad");
        fprintf(out, "UDP %s:%u > %s:%u len=%u cksum=%s\n", s, u.source_port, d, u.destination_port, (unsigned)(u.length - 8), status);
        add_flow(17, &ip, u.source_port, u.destination_port, r->original_len);
        return;
    }
    fprintf(out, "IPv4 %s > %s proto=%u\n", s, d, ip.protocol);
}
int report_capture(const uint8_t * data, size_t length, int summary_only, FILE * out, FILE * err)
{
    if (!out || !err)
        return 2;
    flow_count = 0;
    PcapReader      rd;
    pcap_reader_init(&rd, data, length);
    if (!rd.valid) {
        int is_pcapng = length >= 4 && data[0] == 0x0a && data[1] == 0x0d &&
                        data[2] == 0x0d && data[3] == 0x0a;
        const char *why = is_pcapng ? "pcapng is not supported" :
                          length < 24 ? "file header is truncated" :
                          "invalid pcap header";
        fprintf(err, "%s\n", why);
        return 2;
    }
    FILE *frame_output = summary_only ? tmpfile() : out;
    /* GCOVR_EXCL_START */
    if (!frame_output) {
        fprintf(err, "cannot create temporary output\n");
        return 2;
    }
    /* GCOVR_EXCL_STOP */
    uint32_t        first_sec = 0, first_usec = 0;
    size_t          no = 0;
    for (;;) {
        PcapRecord      rec;
        const char     *why = NULL;
        int             rc = pcap_reader_next(&rd, &rec, &why);
        if (rc == 0)
            break;
        if (rc < 0) {
            fprintf(err, "%s at frame %zu\n", why ? why : "invalid capture", no + 1);
            if (summary_only)
                fclose(frame_output);
            return 2;
        }
        no++;
        if (no == 1) {
            first_sec = rec.seconds;
            first_usec = rec.microseconds;
        }
        {
            double          t = (double)rec.seconds - (double)first_sec + ((double)rec.microseconds - (double)first_usec) / 1000000.0;
            frame(frame_output, no, t, &rec);
        }
    }
    if (summary_only)
        fclose(frame_output);
    if (!summary_only)
        fputc('\n', out);
    for (size_t i = 0; i < flow_count; i++) {
        Flow           *f = &flows[i];
        char            a[16], b[16];
        iptext(f->a, a);
        iptext(f->b, b);
        fprintf(out,
                "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
                f->proto == 6 ? "TCP" : "UDP", a, f->ap, b, f->bp,
                f->packets, f->bytes);
    }
    return 0;
}
