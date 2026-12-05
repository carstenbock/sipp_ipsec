/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 *  XFRM Netlink interface for IPSec SA/SP management via libmnl.
 *  Used for VoLTE IPSec (3GPP TS 33.203) Security Association setup.
 */

#ifdef USE_IPSEC

#include "xfrm_netlink.hpp"
#include "sipp.hpp"

#include <cstring>
#include <cerrno>
#include <cstdlib>
#include <map>

#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/xfrm.h>
#include <linux/netlink.h>
#include <libmnl/libmnl.h>

/* <linux/udp.h> clashes with <netinet/udp.h>, which sipp.hpp pulls in */
#ifndef UDP_ENCAP
#define UDP_ENCAP 100
#endif
#ifndef UDP_ENCAP_ESPINUDP
#define UDP_ENCAP_ESPINUDP 2
#endif

/* Use a fixed buffer size to avoid VLA in C++ */
#define XFRM_BUF_SIZE 8192

static struct mnl_socket *xfrm_nl = nullptr;
static uint32_t xfrm_seq = 0;
static uint32_t xfrm_portid = 0;

static int parse_ip(const char *ip_str, xfrm_address_t *addr, uint16_t *family)
{
    /* An IPv4 address fills 4 of the 16 bytes. The kernel finds a policy by
     * comparing the whole selector, so leftover stack bytes here made a later
     * delete miss the policy it was meant for (ENOENT) and leave it behind. */
    memset(addr, 0, sizeof(*addr));
    if (inet_pton(AF_INET, ip_str, &addr->a4) == 1) {
        *family = AF_INET;
        return 0;
    }
    if (inet_pton(AF_INET6, ip_str, &addr->a6) == 1) {
        *family = AF_INET6;
        return 0;
    }
    return -1;
}

static int xfrm_send_and_recv(struct nlmsghdr *nlh, bool quiet = false)
{
    char buf[XFRM_BUF_SIZE];

    if (mnl_socket_sendto(xfrm_nl, nlh, nlh->nlmsg_len) < 0) {
        WARNING("xfrm netlink send failed: %s", strerror(errno));
        return -1;
    }

    ssize_t ret = mnl_socket_recvfrom(xfrm_nl, buf, sizeof(buf));
    if (ret < 0) {
        WARNING("xfrm netlink recv failed: %s", strerror(errno));
        return -1;
    }

    ret = mnl_cb_run(buf, ret, xfrm_seq, xfrm_portid, nullptr, nullptr);
    if (ret < 0) {
        if (!quiet) {
            WARNING("xfrm netlink response error: %s", strerror(errno));
        }
        return -1;
    }

    return 0;
}

int xfrm_init(void)
{
    /* One socket for the process: every call's IPSecManager calls this. */
    if (xfrm_nl) {
        return 0;
    }
    xfrm_nl = mnl_socket_open(NETLINK_XFRM);
    if (!xfrm_nl) {
        WARNING("Failed to open XFRM netlink socket: %s", strerror(errno));
        return -1;
    }

    if (mnl_socket_bind(xfrm_nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        WARNING("Failed to bind XFRM netlink socket: %s", strerror(errno));
        mnl_socket_close(xfrm_nl);
        xfrm_nl = nullptr;
        return -1;
    }

    xfrm_portid = mnl_socket_get_portid(xfrm_nl);
    return 0;
}

void xfrm_cleanup(void)
{
    if (xfrm_nl) {
        mnl_socket_close(xfrm_nl);
        xfrm_nl = nullptr;
    }
}

int xfrm_add_sa(const char *src_ip, const char *dst_ip,
                uint32_t spi, uint16_t src_port, uint16_t dst_port,
                int proto,
                const char *aalg_name, const unsigned char *aalg_key, int aalg_bits,
                const char *ealg_name, const unsigned char *ealg_key, int ealg_bits)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_usersa_info *sa;
    xfrm_address_t src_addr, dst_addr;
    uint16_t src_family, dst_family;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }

    if (parse_ip(src_ip, &src_addr, &src_family) < 0) {
        WARNING("Invalid source IP: %s", src_ip);
        return -1;
    }
    if (parse_ip(dst_ip, &dst_addr, &dst_family) < 0) {
        WARNING("Invalid destination IP: %s", dst_ip);
        return -1;
    }
    if (src_family != dst_family) {
        WARNING("Source and destination address families must match");
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_NEWSA;
    /* No NLM_F_EXCL: the P-CSCF reuses its small SPI values across
     * challenges, so a run that died uncleanly can leave an SA with the
     * exact (src, dst, spi) tuple a later run re-registers. NEWSA then
     * replaces that stale entry with our current keys instead of failing
     * with EEXIST and pushing the registration out of IPSec. */
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    nlh->nlmsg_seq = ++xfrm_seq;

    sa = (struct xfrm_usersa_info *)mnl_nlmsg_put_extra_header(nlh, sizeof(*sa));

    /* SA selector: match traffic by ports and protocol */
    sa->sel.family = src_family;
    sa->sel.saddr = src_addr;
    sa->sel.daddr = dst_addr;
    sa->sel.sport = htons(src_port);
    sa->sel.dport = htons(dst_port);
    sa->sel.sport_mask = src_port ? 0xFFFF : 0;
    sa->sel.dport_mask = dst_port ? 0xFFFF : 0;
    sa->sel.proto = proto;
    sa->sel.prefixlen_s = (src_family == AF_INET) ? 32 : 128;
    sa->sel.prefixlen_d = (src_family == AF_INET) ? 32 : 128;

    /* SA identification */
    sa->id.daddr = dst_addr;
    sa->id.spi = htonl(spi);
    sa->id.proto = IPPROTO_ESP;

    sa->saddr = src_addr;
    sa->family = src_family;

    /* ESP transport mode */
    sa->mode = XFRM_MODE_TRANSPORT;
    sa->replay_window = 32;
    sa->reqid = spi;

    /* Soft/hard lifetime: no expiry (infinite) */
    sa->lft.soft_byte_limit = XFRM_INF;
    sa->lft.hard_byte_limit = XFRM_INF;
    sa->lft.soft_packet_limit = XFRM_INF;
    sa->lft.hard_packet_limit = XFRM_INF;

    /* Authentication algorithm attribute */
    if (aalg_name && aalg_key) {
        int key_bytes = (aalg_bits + 7) / 8;
        size_t attr_len = sizeof(struct xfrm_algo) + key_bytes;

        /* Build the attribute manually for proper layout */
        struct nlattr *attr = (struct nlattr *)((char *)nlh + MNL_ALIGN(nlh->nlmsg_len));
        attr->nla_type = XFRMA_ALG_AUTH;
        attr->nla_len = MNL_ALIGN(sizeof(struct nlattr) + attr_len);

        struct xfrm_algo *auth_algo = (struct xfrm_algo *)((char *)attr + sizeof(struct nlattr));
        memset(auth_algo, 0, attr_len);
        strncpy(auth_algo->alg_name, aalg_name, sizeof(auth_algo->alg_name) - 1);
        auth_algo->alg_key_len = aalg_bits;

        /* Copy IK (16 bytes) and zero-pad to HMAC-SHA1 key size (20 bytes) if needed */
        memcpy(auth_algo->alg_key, aalg_key, (aalg_bits <= 128) ? 16 : key_bytes);

        nlh->nlmsg_len += MNL_ALIGN(attr->nla_len);
    }

    /* Encryption algorithm attribute */
    if (ealg_name && ealg_key && ealg_bits > 0) {
        int key_bytes = (ealg_bits + 7) / 8;
        size_t attr_len = sizeof(struct xfrm_algo) + key_bytes;

        struct nlattr *attr = (struct nlattr *)((char *)nlh + MNL_ALIGN(nlh->nlmsg_len));
        attr->nla_type = XFRMA_ALG_CRYPT;
        attr->nla_len = MNL_ALIGN(sizeof(struct nlattr) + attr_len);

        struct xfrm_algo *enc_algo = (struct xfrm_algo *)((char *)attr + sizeof(struct nlattr));
        memset(enc_algo, 0, attr_len);
        strncpy(enc_algo->alg_name, ealg_name, sizeof(enc_algo->alg_name) - 1);
        enc_algo->alg_key_len = ealg_bits;
        memcpy(enc_algo->alg_key, ealg_key, key_bytes);

        nlh->nlmsg_len += MNL_ALIGN(attr->nla_len);
    } else if (ealg_name) {
        /* Null cipher: no key needed */
        size_t attr_len = sizeof(struct xfrm_algo);

        struct nlattr *attr = (struct nlattr *)((char *)nlh + MNL_ALIGN(nlh->nlmsg_len));
        attr->nla_type = XFRMA_ALG_CRYPT;
        attr->nla_len = MNL_ALIGN(sizeof(struct nlattr) + attr_len);

        struct xfrm_algo *enc_algo = (struct xfrm_algo *)((char *)attr + sizeof(struct nlattr));
        memset(enc_algo, 0, attr_len);
        strncpy(enc_algo->alg_name, ealg_name, sizeof(enc_algo->alg_name) - 1);
        enc_algo->alg_key_len = 0;

        nlh->nlmsg_len += MNL_ALIGN(attr->nla_len);
    }

    return xfrm_send_and_recv(nlh);
}

int xfrm_del_sa(const char *src_ip, const char *dst_ip,
                uint32_t spi, int /* proto */)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_usersa_id *sa_id;
    xfrm_address_t dst_addr;
    uint16_t dst_family;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }

    if (parse_ip(dst_ip, &dst_addr, &dst_family) < 0) {
        WARNING("Invalid destination IP: %s", dst_ip);
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_DELSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = ++xfrm_seq;

    sa_id = (struct xfrm_usersa_id *)mnl_nlmsg_put_extra_header(nlh, sizeof(*sa_id));
    sa_id->daddr = dst_addr;
    sa_id->spi = htonl(spi);
    sa_id->proto = IPPROTO_ESP;
    sa_id->family = dst_family;

    /* Add source address attribute */
    xfrm_address_t src_addr;
    uint16_t src_family;
    if (parse_ip(src_ip, &src_addr, &src_family) == 0) {
        mnl_attr_put(nlh, XFRMA_SRCADDR, sizeof(src_addr), &src_addr);
    }

    int ret = xfrm_send_and_recv(nlh, true);
    /* Best-effort deletes: nothing to remove is not an error. */
    if (ret < 0 && errno == ENOENT)
        return 0;
    return ret;
}

/* reqid -> if_id of the SWu tunnels whose SAs belong to an XFRM interface */
static std::map<uint32_t, uint32_t> tunnel_if_ids;

void xfrm_forget_tunnel(uint32_t reqid)
{
    tunnel_if_ids.erase(reqid);
}

/* Tunnel-mode template of the SWu SA pair, in the direction of the policy. */
static int fill_tunnel_tmpl(struct xfrm_user_tmpl *tmpl, const XfrmTunnel *tun, int dir)
{
    const char *src = (dir == XFRM_POLICY_OUT) ? tun->local : tun->remote;
    const char *dst = (dir == XFRM_POLICY_OUT) ? tun->remote : tun->local;
    uint16_t src_family, dst_family;

    memset(tmpl, 0, sizeof(*tmpl));
    if (parse_ip(src, &tmpl->saddr, &src_family) < 0 ||
        parse_ip(dst, &tmpl->id.daddr, &dst_family) < 0 ||
        src_family != dst_family) {
        WARNING("Invalid tunnel endpoints: %s / %s", src, dst);
        return -1;
    }
    tmpl->id.proto = IPPROTO_ESP;
    tmpl->family = src_family;
    tmpl->mode = XFRM_MODE_TUNNEL;
    tmpl->reqid = tun->reqid;
    tmpl->aalgos = ~0u;
    tmpl->ealgos = ~0u;
    tmpl->calgos = ~0u;
    return 0;
}

int xfrm_add_tunnel_sa(const char *src_ip, const char *dst_ip,
                       uint32_t spi, uint32_t reqid,
                       uint16_t encap_sport, uint16_t encap_dport,
                       const unsigned char *enc_key, int enc_bits,
                       const unsigned char *auth_key, int auth_bits,
                       uint32_t if_id)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_usersa_info *sa;
    xfrm_address_t src_addr, dst_addr;
    uint16_t src_family, dst_family;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }
    if (parse_ip(src_ip, &src_addr, &src_family) < 0 ||
        parse_ip(dst_ip, &dst_addr, &dst_family) < 0 ||
        src_family != dst_family) {
        WARNING("Invalid tunnel SA addresses: %s -> %s", src_ip, dst_ip);
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_NEWSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    nlh->nlmsg_seq = ++xfrm_seq;

    sa = (struct xfrm_usersa_info *)mnl_nlmsg_put_extra_header(nlh, sizeof(*sa));
    /* Any inner traffic of either family (the policies select): with
     * AF_UNSPEC the kernel sets the SA up for IPv4 and IPv6 packets inside
     * the tunnel, with the outer family it would take only that one */
    sa->sel.family = AF_UNSPEC;
    /* Without this flag the kernel replaces AF_UNSPEC by the outer family */
    sa->flags |= XFRM_STATE_AF_UNSPEC;
    sa->id.daddr = dst_addr;
    sa->id.spi = htonl(spi);
    sa->id.proto = IPPROTO_ESP;
    sa->saddr = src_addr;
    sa->family = src_family;
    sa->mode = XFRM_MODE_TUNNEL;
    sa->replay_window = 32;
    sa->reqid = reqid;
    sa->lft.soft_byte_limit = XFRM_INF;
    sa->lft.hard_byte_limit = XFRM_INF;
    sa->lft.soft_packet_limit = XFRM_INF;
    sa->lft.hard_packet_limit = XFRM_INF;

    /* HMAC-SHA2-256 truncated to 128 bits (RFC 4868); plain XFRMA_ALG_AUTH
     * would give the kernel's 96-bit default and every packet would fail. */
    {
        char abuf[sizeof(struct xfrm_algo_auth) + 64];
        struct xfrm_algo_auth *auth = (struct xfrm_algo_auth *)abuf;
        int key_bytes = auth_bits / 8;
        memset(abuf, 0, sizeof(abuf));
        strncpy(auth->alg_name, "hmac(sha256)", sizeof(auth->alg_name) - 1);
        auth->alg_key_len = auth_bits;
        auth->alg_trunc_len = 128;
        memcpy(auth->alg_key, auth_key, key_bytes);
        mnl_attr_put(nlh, XFRMA_ALG_AUTH_TRUNC, sizeof(*auth) + key_bytes, auth);
    }
    {
        char ebuf[sizeof(struct xfrm_algo) + 64];
        struct xfrm_algo *enc = (struct xfrm_algo *)ebuf;
        int key_bytes = enc_bits / 8;
        memset(ebuf, 0, sizeof(ebuf));
        strncpy(enc->alg_name, XFRM_EALG_AES_CBC, sizeof(enc->alg_name) - 1);
        enc->alg_key_len = enc_bits;
        memcpy(enc->alg_key, enc_key, key_bytes);
        mnl_attr_put(nlh, XFRMA_ALG_CRYPT, sizeof(*enc) + key_bytes, enc);
    }
    {
        struct xfrm_encap_tmpl encap;
        memset(&encap, 0, sizeof(encap));
        encap.encap_type = UDP_ENCAP_ESPINUDP;
        encap.encap_sport = htons(encap_sport);
        encap.encap_dport = htons(encap_dport);
        mnl_attr_put(nlh, XFRMA_ENCAP, sizeof(encap), &encap);
    }
    if (if_id) {
        mnl_attr_put_u32(nlh, XFRMA_IF_ID, if_id);
    }

    int rc = xfrm_send_and_recv(nlh);
    if (rc == 0 && if_id) {
        tunnel_if_ids[reqid] = if_id;
    }
    return rc;
}

/* Selector "everything from inner_ip" (out) or "everything to inner_ip" (in). */
static int fill_inner_selector(struct xfrm_selector *sel, const char *inner_ip, int dir)
{
    xfrm_address_t addr;
    uint16_t family;

    if (parse_ip(inner_ip, &addr, &family) < 0) {
        WARNING("Invalid inner IP: %s", inner_ip);
        return -1;
    }
    sel->family = family;
    if (dir == XFRM_POLICY_OUT) {
        sel->saddr = addr;
        sel->prefixlen_s = (family == AF_INET) ? 32 : 128;
    } else {
        sel->daddr = addr;
        sel->prefixlen_d = (family == AF_INET) ? 32 : 128;
    }
    return 0;
}

int xfrm_add_tunnel_policy(const char *inner_ip, int dir, const XfrmTunnel *tun)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_userpolicy_info *pol;
    struct xfrm_user_tmpl tmpl;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_NEWPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    nlh->nlmsg_seq = ++xfrm_seq;

    pol = (struct xfrm_userpolicy_info *)mnl_nlmsg_put_extra_header(nlh, sizeof(*pol));
    if (fill_inner_selector(&pol->sel, inner_ip, dir) < 0 ||
        fill_tunnel_tmpl(&tmpl, tun, dir) < 0) {
        return -1;
    }
    pol->dir = dir;
    pol->action = XFRM_POLICY_ALLOW;
    pol->priority = 3000;   /* after the IMS policies (2000) */
    pol->lft.soft_byte_limit = XFRM_INF;
    pol->lft.hard_byte_limit = XFRM_INF;
    pol->lft.soft_packet_limit = XFRM_INF;
    pol->lft.hard_packet_limit = XFRM_INF;
    mnl_attr_put(nlh, XFRMA_TMPL, sizeof(tmpl), &tmpl);
    if (tun->if_id) {
        mnl_attr_put_u32(nlh, XFRMA_IF_ID, tun->if_id);
    }

    return xfrm_send_and_recv(nlh);
}

int xfrm_del_tunnel_policy(const char *inner_ip, int dir, uint32_t if_id)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_userpolicy_id *pol_id;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_DELPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = ++xfrm_seq;

    pol_id = (struct xfrm_userpolicy_id *)mnl_nlmsg_put_extra_header(nlh, sizeof(*pol_id));
    if (fill_inner_selector(&pol_id->sel, inner_ip, dir) < 0) {
        return -1;
    }
    pol_id->dir = dir;
    if (if_id) {
        mnl_attr_put_u32(nlh, XFRMA_IF_ID, if_id);
    }

    return xfrm_send_and_recv(nlh, true);
}

int xfrm_add_policy(const char *src_ip, const char *dst_ip,
                    uint16_t src_port, uint16_t dst_port, int proto,
                    int dir, uint32_t spi,
                    const char *tmpl_src, const char *tmpl_dst,
                    const XfrmTunnel *outer)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_userpolicy_info *pol;
    xfrm_address_t src_addr, dst_addr;
    uint16_t src_family, dst_family;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }

    /* The kernel happily keeps duplicate policies, so a run that died
     * uncleanly leaves its policies behind and they pile up run after run.
     * Drop our previous entry first; ENOENT and friends are expected here
     * and ignored. */
    xfrm_del_policy(src_ip, dst_ip, src_port, dst_port, proto, dir);

    if (parse_ip(src_ip, &src_addr, &src_family) < 0) {
        WARNING("Invalid source IP: %s", src_ip);
        return -1;
    }
    if (parse_ip(dst_ip, &dst_addr, &dst_family) < 0) {
        WARNING("Invalid destination IP: %s", dst_ip);
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_NEWPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    nlh->nlmsg_seq = ++xfrm_seq;

    pol = (struct xfrm_userpolicy_info *)mnl_nlmsg_put_extra_header(nlh, sizeof(*pol));

    /* Policy selector */
    pol->sel.family = src_family;
    pol->sel.saddr = src_addr;
    pol->sel.daddr = dst_addr;
    pol->sel.sport = htons(src_port);
    pol->sel.dport = htons(dst_port);
    pol->sel.sport_mask = src_port ? 0xFFFF : 0;
    pol->sel.dport_mask = dst_port ? 0xFFFF : 0;
    pol->sel.proto = proto;
    pol->sel.prefixlen_s = (src_family == AF_INET) ? 32 : 128;
    pol->sel.prefixlen_d = (src_family == AF_INET) ? 32 : 128;

    pol->dir = dir;
    pol->action = XFRM_POLICY_ALLOW;
    pol->priority = 2000;

    pol->lft.soft_byte_limit = XFRM_INF;
    pol->lft.hard_byte_limit = XFRM_INF;
    pol->lft.soft_packet_limit = XFRM_INF;
    pol->lft.hard_packet_limit = XFRM_INF;

    /* SA template: tells kernel which SA to use */
    xfrm_address_t tsrc_addr, tdst_addr;
    uint16_t tsrc_family, tdst_family;
    if (parse_ip(tmpl_src, &tsrc_addr, &tsrc_family) < 0) {
        WARNING("Invalid template source IP: %s", tmpl_src);
        return -1;
    }
    if (parse_ip(tmpl_dst, &tdst_addr, &tdst_family) < 0) {
        WARNING("Invalid template destination IP: %s", tmpl_dst);
        return -1;
    }

    /* tmpls[0] is applied first (innermost); tmpls[1] wraps it in the tunnel */
    struct xfrm_user_tmpl tmpls[2];
    struct xfrm_user_tmpl &tmpl = tmpls[0];
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.id.daddr = tdst_addr;
    tmpl.id.spi = htonl(spi);
    tmpl.id.proto = IPPROTO_ESP;
    tmpl.saddr = tsrc_addr;
    tmpl.family = tsrc_family;
    tmpl.mode = XFRM_MODE_TRANSPORT;
    tmpl.reqid = spi;
    tmpl.aalgos = ~0u;
    tmpl.ealgos = ~0u;
    tmpl.calgos = ~0u;

    /* A tunnel on an XFRM interface is not nested here: the IMS transport SA
     * alone protects the datagram, the route of the inner address leads it
     * through the interface, and the interface's policies put it into the
     * tunnel. Only then is the protected datagram fragmented to the
     * interface's MTU before it enters the tunnel; with both templates in
     * one bundle Linux does not fragment before a transport-mode transform
     * and the inner IPv6 packet is too large for the ePDG to forward (KI-143) */
    if (outer && tunnel_if_ids.count(outer->reqid)) {
        outer = nullptr;
    }
    if (outer && fill_tunnel_tmpl(&tmpls[1], outer, dir) < 0) {
        return -1;
    }

    mnl_attr_put(nlh, XFRMA_TMPL, (outer ? 2 : 1) * sizeof(tmpl), tmpls);

    return xfrm_send_and_recv(nlh);
}

int xfrm_del_policy(const char *src_ip, const char *dst_ip,
                    uint16_t src_port, uint16_t dst_port, int proto,
                    int dir)
{
    char buf[XFRM_BUF_SIZE];
    struct nlmsghdr *nlh;
    struct xfrm_userpolicy_id *pol_id;
    xfrm_address_t src_addr, dst_addr;
    uint16_t src_family, dst_family;

    if (!xfrm_nl) {
        WARNING("XFRM netlink not initialized");
        return -1;
    }

    if (parse_ip(src_ip, &src_addr, &src_family) < 0) {
        WARNING("Invalid source IP: %s", src_ip);
        return -1;
    }
    if (parse_ip(dst_ip, &dst_addr, &dst_family) < 0) {
        WARNING("Invalid destination IP: %s", dst_ip);
        return -1;
    }

    memset(buf, 0, sizeof(buf));
    nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = XFRM_MSG_DELPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = ++xfrm_seq;

    pol_id = (struct xfrm_userpolicy_id *)mnl_nlmsg_put_extra_header(nlh, sizeof(*pol_id));

    pol_id->sel.family = src_family;
    pol_id->sel.saddr = src_addr;
    pol_id->sel.daddr = dst_addr;
    pol_id->sel.sport = htons(src_port);
    pol_id->sel.dport = htons(dst_port);
    pol_id->sel.sport_mask = src_port ? 0xFFFF : 0;
    pol_id->sel.dport_mask = dst_port ? 0xFFFF : 0;
    pol_id->sel.proto = proto;
    pol_id->sel.prefixlen_s = (src_family == AF_INET) ? 32 : 128;
    pol_id->sel.prefixlen_d = (src_family == AF_INET) ? 32 : 128;
    pol_id->dir = dir;

    int ret = xfrm_send_and_recv(nlh, true);
    /* Best-effort deletes: nothing to remove is not an error. */
    if (ret < 0 && errno == ENOENT)
        return 0;
    return ret;
}

#endif /* USE_IPSEC */
