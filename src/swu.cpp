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
 *  SWu client for VoWiFi: IKEv2 initiator (RFC 7296) with EAP-AKA'
 *  (RFC 5448) or EAP-AKA (RFC 4187) toward an ePDG, 3GPP TS 24.302 §7.2 /
 *  TS 33.402 §8.
 *
 *  Deliberately minimal: one proposal (AES-CBC-256, HMAC-SHA2-256-128,
 *  PRF-HMAC-SHA2-256, MODP-2048), IPv4, EAP-only authentication of the
 *  ePDG (RFC 5998), no rekeying, no MOBIKE.
 */

#ifdef USE_SWU

#include "swu.hpp"
#include "sipp.hpp"
#include "xfrm_netlink.hpp"
#include "milenage.h"

#include <cstdarg>
#include <cstring>
#include <cerrno>
#include <set>

#include <unistd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <linux/xfrm.h>
#include <linux/rtnetlink.h>
#include <linux/fib_rules.h>
#include <linux/if_link.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <libmnl/libmnl.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

/* <linux/udp.h> clashes with <netinet/udp.h>, which sipp.hpp pulls in */
#ifndef UDP_ENCAP
#define UDP_ENCAP 100
#endif
#ifndef UDP_ENCAP_ESPINUDP
#define UDP_ENCAP_ESPINUDP 2
#endif

/* IKEv2 constants (RFC 7296 §3) */
enum {
    EXCH_IKE_SA_INIT = 34, EXCH_IKE_AUTH = 35, EXCH_CREATE_CHILD_SA = 36,
    EXCH_INFORMATIONAL = 37,
    PL_SA = 33, PL_KE = 34, PL_IDI = 35, PL_IDR = 36, PL_AUTH = 39,
    PL_NONCE = 40, PL_NOTIFY = 41, PL_DELETE = 42, PL_TSI = 44, PL_TSR = 45,
    PL_SK = 46, PL_CP = 47, PL_EAP = 48,
    FLAG_INITIATOR = 0x08, FLAG_RESPONSE = 0x20,
    IKE_PORT = 500,
    N_NO_ADDITIONAL_SAS = 35, N_INITIAL_CONTACT = 16384, N_REKEY_SA = 16393, N_NAT_SRC = 16388,
    N_NAT_DST = 16389, N_COOKIE = 16390, N_EAP_ONLY = 16417,
    N_USE_PPK = 16435, N_PPK_IDENTITY = 16436, N_NO_PPK_AUTH = 16437, /* RFC 8784 */
    PPK_ID_FIXED = 2,
    N_DEVICE_IDENTITY = 41101,  /* 3GPP TS 24.302 clause 8.2.9.2 */
    N_FIRST_STATUS = 16384,     /* notify types below this are errors */
    IKE_HDR_LEN = 28, IKE_NATT_PORT = 4500
};

/* EAP / EAP-AKA' constants (RFC 3748, RFC 4187 §11, RFC 5448) */
enum {
    EAP_REQUEST = 1, EAP_RESPONSE = 2, EAP_SUCCESS = 3, EAP_FAILURE = 4,
    EAP_TYPE_IDENTITY = 1, EAP_TYPE_AKA = 23, EAP_TYPE_AKA_PRIME = 50,
    AKA_CHALLENGE = 1, AKA_IDENTITY = 5, AKA_NOTIFICATION = 12,
    AT_RAND = 1, AT_AUTN = 2, AT_RES = 3, AT_MAC = 11, AT_NOTIFICATION = 12,
    AT_IDENTITY = 14, AT_KDF_INPUT = 23, AT_KDF = 24
};

#define SWU_RETRANS_MS   1000   /* first retransmission; doubles each time */
#define SWU_MAX_RETRANS  4
#define SWU_INNER_DEV    "lo"   /* inner addresses only have to be local */
#define SWU_XFRMI_MTU    1280   /* IPv6 minimum MTU, as a phone sizes its tunnel */

static std::set<SwuSession *> all_sessions;
static std::set<SwuSession *> pending_sessions;     /* with an unanswered request */
static int swu_epfd = -1;

/* --- byte helpers ------------------------------------------------------- */

static void put8(SwuBytes &b, uint8_t v) { b.push_back(v); }
static void put16(SwuBytes &b, uint16_t v) { b.push_back(v >> 8); b.push_back(v & 0xff); }
static void put32(SwuBytes &b, uint32_t v) { put16(b, v >> 16); put16(b, v & 0xffff); }
static void put(SwuBytes &b, const uint8_t *p, size_t n) { b.insert(b.end(), p, p + n); }
static void put(SwuBytes &b, const SwuBytes &o) { b.insert(b.end(), o.begin(), o.end()); }
static uint16_t get16(const uint8_t *p) { return (p[0] << 8) | p[1]; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)get16(p) << 16) | get16(p + 2); }

static SwuBytes hmac256(const SwuBytes &key, const uint8_t *data, size_t len)
{
    SwuBytes out(32);
    unsigned int outlen = 32;
    HMAC(EVP_sha256(), key.data(), key.size(), data, len, out.data(), &outlen);
    return out;
}

static SwuBytes hmac256(const SwuBytes &key, const SwuBytes &data)
{
    return hmac256(key, data.data(), data.size());
}

static bool aes_cbc(bool encrypt, const SwuBytes &key, const uint8_t *iv,
                    const uint8_t *in, size_t len, SwuBytes &out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n1 = 0, n2 = 0;
    out.resize(len + 16);
    bool ok = ctx &&
        EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv, encrypt) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_CipherUpdate(ctx, out.data(), &n1, in, len) == 1 &&
        EVP_CipherFinal_ex(ctx, out.data() + n1, &n2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    out.resize(ok ? n1 + n2 : 0);
    return ok;
}

/* MODP-2048 (group 14, RFC 3526) with a 256-bit exponent */
static bool dh_compute(const SwuBytes *peer_pub, SwuBytes &priv, SwuBytes &out)
{
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_get_rfc3526_prime_2048(nullptr);
    BIGNUM *base = BN_new(), *x = BN_new(), *y = BN_new();
    bool ok = ctx && p && base && x && y;

    if (ok && peer_pub) {
        ok = BN_bin2bn(peer_pub->data(), peer_pub->size(), base) &&
             BN_bin2bn(priv.data(), priv.size(), x) &&
             !BN_is_zero(base) && !BN_is_one(base) && BN_cmp(base, p) < 0;
    } else if (ok) {
        ok = BN_set_word(base, 2) && BN_rand(x, 256, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY);
        if (ok) {
            priv.resize(32);
            BN_bn2binpad(x, priv.data(), 32);
        }
    }
    if (ok) {
        out.resize(256);
        ok = BN_mod_exp(y, base, x, p, ctx) && BN_bn2binpad(y, out.data(), 256) == 256;
    }
    BN_free(base);
    BN_clear_free(x);
    BN_clear_free(y);
    BN_free(p);
    BN_CTX_free(ctx);
    return ok;
}

/* --- key derivation ----------------------------------------------------- */

SwuBytes swu_prf_plus(const SwuBytes &key, const SwuBytes &seed, size_t len)
{
    SwuBytes out, t;
    for (uint8_t i = 1; out.size() < len; i++) {
        SwuBytes in(t);
        put(in, seed);
        put8(in, i);
        t = hmac256(key, in);
        put(out, t);
    }
    out.resize(len);
    return out;
}

SwuBytes swu_rekeyed_ike_keymat(const SwuBytes &old_sk_d, const SwuBytes &shared,
                                const SwuBytes &nonce_i, const SwuBytes &nonce_r,
                                const uint8_t spi_i[8], const uint8_t spi_r[8])
{
    SwuBytes in(shared);
    put(in, nonce_i);
    put(in, nonce_r);
    SwuBytes skeyseed = hmac256(old_sk_d, in);
    SwuBytes seed(nonce_i);
    put(seed, nonce_r);
    put(seed, spi_i, 8);
    put(seed, spi_r, 8);
    return swu_prf_plus(skeyseed, seed, 7 * 32);
}

SwuBytes swu_child_keymat(const SwuBytes &sk_d, const SwuBytes &shared,
                          const SwuBytes &nonce_i, const SwuBytes &nonce_r)
{
    SwuBytes seed(shared);
    put(seed, nonce_i);
    put(seed, nonce_r);
    return swu_prf_plus(sk_d, seed, 4 * 32);
}

void swu_apply_ppk(const SwuBytes &ppk, SwuBytes &sk_d, SwuBytes &sk_pi, SwuBytes &sk_pr)
{
    sk_d = swu_prf_plus(ppk, sk_d, sk_d.size());
    sk_pi = swu_prf_plus(ppk, sk_pi, sk_pi.size());
    sk_pr = swu_prf_plus(ppk, sk_pr, sk_pr.size());
}

bool swu_unhex(const std::string &hex, SwuBytes &out)
{
    out.clear();
    if (hex.size() % 2) {
        return false;
    }
    for (size_t i = 0; i < hex.size(); i += 2) {
        if (!isxdigit((unsigned char)hex[i]) || !isxdigit((unsigned char)hex[i + 1])) {
            return false;
        }
        out.push_back(strtoul(hex.substr(i, 2).c_str(), nullptr, 16));
    }
    return true;
}

/* --- ETSI GS QKD 014 key delivery (master SAE) --------------------------- */

std::string swu_qkd_url_encode(const std::string &s)
{
    std::string out;
    char buf[4];
    for (size_t i = 0; i < s.size(); i++) {
        unsigned char c = s[i];
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            out += c;
        } else {
            snprintf(buf, sizeof(buf), "%%%02X", c);
            out += buf;
        }
    }
    return out;
}

/* Value of the first "name": "value" member after position from */
static bool json_string(const std::string &json, const char *name, size_t from, std::string &out)
{
    std::string quoted = std::string("\"") + name + "\"";
    size_t p = json.find(quoted, from);
    if (p == std::string::npos) {
        return false;
    }
    p = json.find_first_not_of(" \t\r\n", p + quoted.size());
    if (p == std::string::npos || json[p] != ':') {
        return false;
    }
    p = json.find_first_not_of(" \t\r\n", p + 1);
    if (p == std::string::npos || json[p] != '"') {
        return false;
    }
    size_t end = json.find('"', p + 1);
    if (end == std::string::npos) {
        return false;
    }
    /* key IDs and base64 contain no escapes */
    out = json.substr(p + 1, end - p - 1);
    return out.find('\\') == std::string::npos;
}

bool swu_qkd_parse_key_container(const std::string &json, std::string &key_id, SwuBytes &key)
{
    std::string b64;
    size_t keys = json.find("\"keys\"");
    if (keys == std::string::npos || !json_string(json, "key_ID", keys, key_id) ||
        !json_string(json, "key", keys, b64) || b64.empty() || b64.size() % 4) {
        return false;
    }
    key.assign(b64.size() / 4 * 3, 0);
    int n = EVP_DecodeBlock(key.data(), (const unsigned char *)b64.data(), b64.size());
    if (n < 0) {
        return false;
    }
    size_t pad = b64[b64.size() - 1] != '=' ? 0 : b64[b64.size() - 2] != '=' ? 1 : 2;
    key.resize(n - pad);
    return !key_id.empty() && !key.empty();
}

bool swu_qkd_get_key(const SwuQkdConfig &q, std::string &key_id, SwuBytes &key,
                     std::string &err)
{
    static const char scheme[] = "https://";
    if (q.kme.compare(0, sizeof(scheme) - 1, scheme) != 0) {
        err = "the KME URL must start with https:// (ETSI GS QKD 014 clause 5.1)";
        return false;
    }
    std::string hostport = q.kme.substr(sizeof(scheme) - 1);
    hostport = hostport.substr(0, hostport.find('/'));
    std::string host = hostport.substr(0, hostport.rfind(':') == std::string::npos ?
                                          std::string::npos : hostport.rfind(':'));
    if (hostport.find(':') == std::string::npos) {
        hostport += ":443";
    }

    bool ok = false;
    std::string response;
    SSL *ssl = nullptr;
    BIO *bio = nullptr;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    do {
        if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
            SSL_CTX_load_verify_locations(ctx, q.ca.c_str(), nullptr) != 1 ||
            SSL_CTX_use_certificate_chain_file(ctx, q.cert.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, q.key.c_str(), SSL_FILETYPE_PEM) != 1) {
            err = "cannot load the CA, certificate or key for the KME";
            break;
        }
        /* Clause 5.1: the SAE verifies the KME's certificate and identity */
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        bio = BIO_new_ssl_connect(ctx);
        if (!bio || BIO_get_ssl(bio, &ssl) != 1 || !ssl) {
            err = "cannot set up TLS";
            break;
        }
        BIO_set_conn_hostname(bio, hostport.c_str());
        SSL_set_tlsext_host_name(ssl, host.c_str());
        SSL_set1_host(ssl, host.c_str());
        if (BIO_do_connect(bio) != 1 || BIO_do_handshake(bio) != 1) {
            long v = SSL_get_verify_result(ssl);
            err = "cannot connect to the KME at " + hostport + ": " +
                  (v != X509_V_OK ? X509_verify_cert_error_string(v)
                                  : ERR_reason_error_string(ERR_peek_last_error())
                                        ? ERR_reason_error_string(ERR_peek_last_error())
                                        : strerror(errno));
            break;
        }
        struct timeval tv = { 5, 0 };
        int fd = -1;
        BIO_get_fd(bio, &fd);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        /* RFC 8784 section 6 asks for 256 bits */
        static const char body[] = "{\"number\":1,\"size\":256}";
        std::string req = "POST /api/v1/keys/" + swu_qkd_url_encode(q.slave_sae) +
                          "/enc_keys HTTP/1.1\r\nHost: " + hostport +
                          "\r\nContent-Type: application/json\r\nContent-Length: " +
                          std::to_string(sizeof(body) - 1) +
                          "\r\nConnection: close\r\n\r\n" + body;
        if (BIO_write(bio, req.data(), req.size()) != (int)req.size()) {
            err = "cannot send the request to the KME";
            break;
        }
        char buf[2048];
        int n;
        while (response.size() < 65536 && (n = BIO_read(bio, buf, sizeof(buf))) > 0) {
            response.append(buf, n);
        }
        size_t hdr_end = response.find("\r\n\r\n");
        if (response.compare(0, 9, "HTTP/1.1 ") != 0 || hdr_end == std::string::npos) {
            err = "no HTTP response from the KME";
            break;
        }
        if (response.compare(9, 3, "200") != 0) {
            err = "the KME answered " + response.substr(9, 3) + ": " +
                  response.substr(hdr_end + 4, 200);
            break;
        }
        if (!swu_qkd_parse_key_container(response.substr(hdr_end + 4), key_id, key)) {
            err = "the KME's answer is not a key container";
            break;
        }
        ok = true;
    } while (false);
    if (bio) {
        BIO_free_all(bio);
    }
    if (ctx) {
        SSL_CTX_free(ctx);
    }
    return ok;
}

void swu_aka_prime_ckik(const uint8_t ck[16], const uint8_t ik[16],
                        const std::string &network_name,
                        const uint8_t sqn_xor_ak[6],
                        uint8_t ck_prime[16], uint8_t ik_prime[16])
{
    SwuBytes key, s;
    put(key, ck, 16);
    put(key, ik, 16);
    put8(s, 0x20);      /* FC */
    put(s, (const uint8_t *)network_name.data(), network_name.size());
    put16(s, network_name.size());
    put(s, sqn_xor_ak, 6);
    put16(s, 6);
    SwuBytes h = hmac256(key, s);
    memcpy(ck_prime, h.data(), 16);
    memcpy(ik_prime, h.data() + 16, 16);
}

void swu_aka_prime_keys(const uint8_t ck_prime[16], const uint8_t ik_prime[16],
                        const std::string &identity, SwuAkaPrimeKeys &out)
{
    /* PRF' (RFC 5448 §3.4) is the same construction as IKEv2's prf+ */
    static const char label[] = "EAP-AKA'";
    SwuBytes key, s;
    put(key, ik_prime, 16);
    put(key, ck_prime, 16);
    put(s, (const uint8_t *)label, sizeof(label) - 1);
    put(s, (const uint8_t *)identity.data(), identity.size());
    SwuBytes mk = swu_prf_plus(key, s, 208);
    memcpy(out.k_encr, mk.data(), 16);
    memcpy(out.k_aut, mk.data() + 16, 32);
    memcpy(out.k_re, mk.data() + 48, 32);
    memcpy(out.msk, mk.data() + 80, 64);
    memcpy(out.emsk, mk.data() + 144, 64);
}

/* SHA-1 compression of one block without padding: "G" of FIPS 186-2 */
static void sha1_compress(uint32_t h[5], const uint8_t block[64])
{
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 16; i++) {
        w[i] = get32(block + 4 * i);
    }
    for (int i = 16; i < 80; i++) {
        uint32_t x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (x << 1) | (x >> 31);
    }
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }
        uint32_t t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d;
        d = c;
        c = (b << 30) | (b >> 2);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

/* FIPS 186-2 change notice 1 generator with b = 160 and no XSEED, as
 * profiled by RFC 4186 Appendix B / RFC 4187 §7 */
void swu_fips186_prf(const uint8_t mk[20], uint8_t *out, size_t len)
{
    uint8_t xkey[20];
    memcpy(xkey, mk, 20);
    for (size_t done = 0; done < len;) {
        uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
        uint8_t block[64], w[20];
        memset(block, 0, sizeof(block));
        memcpy(block, xkey, 20);
        sha1_compress(h, block);
        for (int i = 0; i < 5; i++) {
            w[4 * i] = h[i] >> 24;
            w[4 * i + 1] = h[i] >> 16;
            w[4 * i + 2] = h[i] >> 8;
            w[4 * i + 3] = h[i];
        }
        /* XKEY = (1 + XKEY + w) mod 2^160 */
        unsigned int carry = 1;
        for (int i = 19; i >= 0; i--) {
            carry += xkey[i] + w[i];
            xkey[i] = carry;
            carry >>= 8;
        }
        size_t n = len - done < 20 ? len - done : 20;
        memcpy(out + done, w, n);
        done += n;
    }
}

void swu_aka_keys(const uint8_t ck[16], const uint8_t ik[16],
                  const std::string &identity, SwuAkaKeys &out)
{
    SwuBytes in;
    uint8_t mk[SHA_DIGEST_LENGTH], keys[160];
    put(in, (const uint8_t *)identity.data(), identity.size());
    put(in, ik, 16);
    put(in, ck, 16);
    SHA1(in.data(), in.size(), mk);
    swu_fips186_prf(mk, keys, sizeof(keys));
    memcpy(out.k_encr, keys, 16);
    memcpy(out.k_aut, keys + 16, 16);
    memcpy(out.msk, keys + 32, 64);
    memcpy(out.emsk, keys + 96, 64);
}

/* AT_MAC: HMAC-SHA-256-128 for EAP-AKA', HMAC-SHA1-128 for EAP-AKA */
static SwuBytes aka_mac(bool prime, const SwuBytes &k_aut, const SwuBytes &packet)
{
    uint8_t md[EVP_MAX_MD_SIZE];
    unsigned int len = sizeof(md);
    HMAC(prime ? EVP_sha256() : EVP_sha1(), k_aut.data(), k_aut.size(),
         packet.data(), packet.size(), md, &len);
    return SwuBytes(md, md + 16);
}

/* --- inner address on the local host ------------------------------------ */

static int inner_addr(const char *ip, bool add)
{
    char buf[512];
    uint8_t a[16];
    int family = strchr(ip, ':') ? AF_INET6 : AF_INET;
    size_t alen = family == AF_INET ? 4 : 16;
    unsigned int ifindex = if_nametoindex(SWU_INNER_DEV);
    struct mnl_socket *nl;
    int rc = -1;

    if (!ifindex || inet_pton(family, ip, a) != 1) {
        return -1;
    }
    if (!(nl = mnl_socket_open(NETLINK_ROUTE))) {
        return -1;
    }
    if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) == 0) {
        memset(buf, 0, sizeof(buf));
        struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
        nlh->nlmsg_type = add ? RTM_NEWADDR : RTM_DELADDR;
        nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_REPLACE : 0);
        nlh->nlmsg_seq = 1;
        struct ifaddrmsg *ifa = (struct ifaddrmsg *)mnl_nlmsg_put_extra_header(nlh, sizeof(*ifa));
        ifa->ifa_family = family;
        ifa->ifa_prefixlen = alen * 8;
        ifa->ifa_index = ifindex;
        /* No duplicate address detection: a tentative address cannot be
         * bound for a second, and nobody else is on this link */
        ifa->ifa_flags = family == AF_INET6 ? IFA_F_NODAD : 0;
        mnl_attr_put(nlh, IFA_LOCAL, alen, a);
        mnl_attr_put(nlh, IFA_ADDRESS, alen, a);
        if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) >= 0) {
            ssize_t n = mnl_socket_recvfrom(nl, buf, sizeof(buf));
            if (n > 0 && mnl_cb_run(buf, n, 1, mnl_socket_get_portid(nl), nullptr, nullptr) >= 0) {
                rc = 0;
            }
        }
    }
    mnl_socket_close(nl);
    return rc;
}

/*
 * Routing for the inner addresses of a session with IPv6. The kernel only
 * looks for an IPsec policy once it has a route, and a host without IPv6
 * connectivity has none for the destinations behind the tunnel: so every
 * inner address of such a session gets a rule "from <address> lookup <our
 * table>", and that table a default route per family.
 *
 * The route leads through an XFRM interface of this process (MTU 1280),
 * whose if_id the tunnel SAs and policies carry. A datagram larger than the
 * tunnel can take is then fragmented before it is encrypted, also when the
 * IMS IPsec SA protects it, as on a phone; with the inner packet sent whole
 * the ePDG could not forward it (IPv6 routers do not fragment, KI-143).
 * Without the interface (kernel without xfrm_interface) the route uses lo
 * and the tunnel policies alone, as before. IPv4-only sessions need no rule
 * as long as the host has a default route, and keep the plain policies.
 */
static uint32_t swu_route_table()
{
    return 21000 + getpid() % 1000;
}

static int rtnl_send(struct nlmsghdr *nlh)
{
    char buf[512];
    int rc = -1;
    struct mnl_socket *nl = mnl_socket_open(NETLINK_ROUTE);
    if (!nl) {
        return -1;
    }
    nlh->nlmsg_seq = 1;
    if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) == 0 &&
        mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) >= 0) {
        ssize_t n = mnl_socket_recvfrom(nl, buf, sizeof(buf));
        if (n > 0 && mnl_cb_run(buf, n, 1, mnl_socket_get_portid(nl), nullptr, nullptr) >= 0) {
            rc = 0;
        }
    }
    mnl_socket_close(nl);
    return rc;
}

static void xfrmi_name(char *name, size_t len)
{
    snprintf(name, len, "sippswu%u", swu_route_table());
}

/* 1 = this process's XFRM interface is up, -1 = cannot be created, 0 = not tried */
static int xfrmi_state = 0;

static int xfrmi_link(bool add)
{
    char buf[512], name[IFNAMSIZ];
    xfrmi_name(name, sizeof(name));
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = add ? RTM_NEWLINK : RTM_DELLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    struct ifinfomsg *ifi = (struct ifinfomsg *)mnl_nlmsg_put_extra_header(nlh, sizeof(*ifi));
    ifi->ifi_family = AF_UNSPEC;
    mnl_attr_put_strz(nlh, IFLA_IFNAME, name);
    if (add) {
        ifi->ifi_flags = IFF_UP;
        ifi->ifi_change = IFF_UP;
        mnl_attr_put_u32(nlh, IFLA_MTU, SWU_XFRMI_MTU);
        struct nlattr *info = mnl_attr_nest_start(nlh, IFLA_LINKINFO);
        mnl_attr_put_strz(nlh, IFLA_INFO_KIND, "xfrm");
        struct nlattr *data = mnl_attr_nest_start(nlh, IFLA_INFO_DATA);
        mnl_attr_put_u32(nlh, IFLA_XFRM_IF_ID, swu_route_table());
        mnl_attr_nest_end(nlh, data);
        mnl_attr_nest_end(nlh, info);
    }
    return rtnl_send(nlh);
}

/* if_id for a new session with IPv6: the interface's, or 0 without one */
static uint32_t xfrmi_if_id()
{
    if (xfrmi_state == 0) {
        char name[IFNAMSIZ], path[128];
        xfrmi_name(name, sizeof(name));
        xfrmi_link(false);      /* left by a run that crashed */
        if (xfrmi_link(true) < 0) {
            WARNING("SWu: cannot create the XFRM interface %s (%s): inner IPv6 packets are "
                    "not fragmented to the tunnel, large protected ones may be lost (KI-143)",
                    name, strerror(errno));
            xfrmi_state = -1;
        } else {
            xfrmi_state = 1;
            /* Decrypted inner packets are received on the interface */
            snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", name);
            int fd = open(path, O_WRONLY);
            if (fd < 0 || write(fd, "0", 1) != 1) {
                WARNING("SWu: cannot enable IPv6 on %s: if the host disables it on new "
                        "interfaces, inner IPv6 packets will not be received", name);
            }
            if (fd >= 0) {
                close(fd);
            }
        }
    }
    return xfrmi_state > 0 ? swu_route_table() : 0;
}

static int inner_route(int family, bool add)
{
    char buf[256], name[IFNAMSIZ];
    xfrmi_name(name, sizeof(name));
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_REPLACE : 0);
    struct rtmsg *rtm = (struct rtmsg *)mnl_nlmsg_put_extra_header(nlh, sizeof(*rtm));
    rtm->rtm_family = family;
    rtm->rtm_table = RT_TABLE_UNSPEC;
    rtm->rtm_protocol = RTPROT_STATIC;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = RTN_UNICAST;
    mnl_attr_put_u32(nlh, RTA_TABLE, swu_route_table());
    if (add) {
        mnl_attr_put_u32(nlh, RTA_OIF, if_nametoindex(xfrmi_state > 0 ? name : SWU_INNER_DEV));
    }
    return rtnl_send(nlh);
}

static int inner_rule(const char *ip, bool add)
{
    char buf[256];
    uint8_t a[16];
    int family = strchr(ip, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(family, ip, a) != 1) {
        return -1;
    }
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    struct fib_rule_hdr *frh = (struct fib_rule_hdr *)mnl_nlmsg_put_extra_header(nlh, sizeof(*frh));
    frh->family = family;
    frh->src_len = family == AF_INET ? 32 : 128;
    frh->table = RT_TABLE_UNSPEC;
    frh->action = FR_ACT_TO_TBL;
    mnl_attr_put(nlh, FRA_SRC, family == AF_INET ? 4 : 16, a);
    mnl_attr_put_u32(nlh, FRA_TABLE, swu_route_table());
    return rtnl_send(nlh);
}

/*
 * A decrypted inner packet counts as received on the interface the ESP
 * packet came in on. If IPv6 is switched off there (the default in many
 * containers), the kernel discards every inner IPv6 packet: switch it on
 * for the interface that has our outer address. Best effort.
 */
static void enable_ipv6_on_outer(const std::string &outer_ip)
{
    struct ifaddrs *ifs = nullptr;
    struct in_addr want;
    if (inet_pton(AF_INET, outer_ip.c_str(), &want) != 1 || getifaddrs(&ifs) != 0) {
        return;
    }
    for (struct ifaddrs *i = ifs; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET &&
            ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr == want.s_addr) {
            char path[128];
            snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", i->ifa_name);
            int fd = open(path, O_RDWR);
            char cur = '0';
            if (fd >= 0) {
                if (read(fd, &cur, 1) == 1 && cur != '0' &&
                    (lseek(fd, 0, SEEK_SET) != 0 || write(fd, "0", 1) != 1)) {
                    WARNING("SWu: IPv6 is disabled on %s and cannot be enabled: inner IPv6 "
                            "packets will not be received", i->ifa_name);
                }
                close(fd);
            } else {
                WARNING("SWu: cannot check whether IPv6 is enabled on %s (%s): if it is not, "
                        "inner IPv6 packets will not be received", i->ifa_name, strerror(errno));
            }
            break;
        }
    }
    freeifaddrs(ifs);
}

/* --- IKEv2 encoding ----------------------------------------------------- */

static void put_transform(SwuBytes &b, bool last, uint8_t type, uint16_t id, int keylen)
{
    put8(b, last ? 0 : 3);
    put8(b, 0);
    put16(b, keylen ? 12 : 8);
    put8(b, type);
    put8(b, 0);
    put16(b, id);
    if (keylen) {
        put16(b, 0x800e);   /* Key Length attribute */
        put16(b, keylen);
    }
}

/* One proposal: AES-CBC-256 + HMAC-SHA2-256-128, for IKE or ESP.
 * esp_dh: the Child SA gets its own MODP-2048 exchange (a rekey with PFS).
 * ike_spi: our SPI of the new IKE SA (a rekey; none in IKE_SA_INIT). */
static SwuBytes sa_body(bool esp, uint32_t esp_spi, bool esp_dh = false,
                        const uint8_t *ike_spi = nullptr)
{
    SwuBytes t;
    size_t spi_size = esp ? 4 : ike_spi ? 8 : 0;
    put_transform(t, false, 1, 12, 256);    /* ENCR_AES_CBC */
    if (esp) {
        put_transform(t, false, 3, 12, 0);  /* AUTH_HMAC_SHA2_256_128 */
        if (esp_dh) {
            put_transform(t, false, 4, 14, 0);
        }
        put_transform(t, true, 5, 0, 0);    /* no ESN */
    } else {
        put_transform(t, false, 2, 5, 0);   /* PRF_HMAC_SHA2_256 */
        put_transform(t, false, 3, 12, 0);
        put_transform(t, true, 4, 14, 0);   /* MODP-2048 */
    }
    SwuBytes b;
    put8(b, 0);
    put8(b, 0);
    put16(b, 8 + spi_size + t.size());
    put8(b, 1);                 /* proposal number */
    put8(b, esp ? 3 : 1);       /* protocol: ESP / IKE */
    put8(b, spi_size);
    put8(b, esp && !esp_dh ? 3 : 4);    /* number of transforms */
    if (esp) {
        put32(b, esp_spi);
    } else if (ike_spi) {
        put(b, ike_spi, 8);
    }
    put(b, t);
    return b;
}

/* Traffic selectors: any address of the families wanted */
static SwuBytes ts_body(bool want4, bool want6)
{
    SwuBytes b;
    put8(b, (want4 ? 1 : 0) + (want6 ? 1 : 0));
    b.resize(4, 0);
    if (want4) {
        put8(b, 7);         /* TS_IPV4_ADDR_RANGE */
        put8(b, 0);
        put16(b, 16);
        put16(b, 0);
        put16(b, 65535);
        put32(b, 0);
        put32(b, 0xffffffff);
    }
    if (want6) {
        put8(b, 8);         /* TS_IPV6_ADDR_RANGE */
        put8(b, 0);
        put16(b, 40);
        put16(b, 0);
        put16(b, 65535);
        b.insert(b.end(), 16, 0x00);
        b.insert(b.end(), 16, 0xff);
    }
    return b;
}

static SwuBytes notify_body(uint16_t type, const SwuBytes &data = SwuBytes())
{
    SwuBytes b;
    put8(b, 0);     /* not about an existing SA */
    put8(b, 0);
    put16(b, type);
    put(b, data);
    return b;
}

static SwuBytes nat_hash(const uint8_t spi_i[8], const std::string &ip, uint16_t port)
{
    SwuBytes in, out(SHA_DIGEST_LENGTH);
    struct in_addr a;
    memset(&a, 0, sizeof(a));
    inet_pton(AF_INET, ip.c_str(), &a);
    put(in, spi_i, 8);
    in.resize(16, 0);   /* SPIr is still zero */
    put(in, (const uint8_t *)&a, 4);
    put16(in, port);
    SHA1(in.data(), in.size(), out.data());
    return out;
}

/* Walk a payload chain. Stops at SK, whose body is everything that is left. */
static bool parse_payloads(uint8_t type, const uint8_t *p, size_t len,
                           std::vector<std::pair<uint8_t, SwuBytes> > &out)
{
    size_t off = 0;
    while (type != 0) {
        if (off + 4 > len) {
            return false;
        }
        uint8_t next = p[off];
        size_t plen = get16(p + off + 2);
        if (plen < 4 || off + plen > len) {
            return false;
        }
        out.push_back(std::make_pair(type, SwuBytes(p + off + 4, p + off + plen)));
        if (type == PL_SK) {
            /* "next" names the first payload inside; keep it for the caller */
            out.back().second.insert(out.back().second.begin(), next);
            return true;
        }
        off += plen;
        type = next;
    }
    return true;
}

/* --- session ------------------------------------------------------------ */

SwuSession::SwuSession(const SwuConfig &cfg) :
    cfg_(cfg), state_(SWU_IDLE), fd_(-1),
    child_spi_i_(0), child_spi_r_(0),
    next_msgid_(0), retrans_at_(0), retrans_count_(0),
    last_peer_msgid_(0xffffffff),
    keepalive_at_(0), natt_(false), outer_port_(0), reqid_(0), if_id_(0),
    sa_out_(false), sa_in_(false), pol_out_(false), pol_in_(false), addr_(false),
    pol6_out_(false), pol6_in_(false), addr6_(false), rule4_(false)
{
    rekey_ = REKEY_NONE;
    rekey_pfs_ = false;
    rekey_child_spi_i_ = old_child_spi_i_ = old_child_spi_r_ = 0;
    memset(spi_i_, 0, sizeof(spi_i_));
    memset(spi_r_, 0, sizeof(spi_r_));
    all_sessions.insert(this);
}

SwuSession::~SwuSession()
{
    if (state_ == SWU_ESTABLISHED) {
        /* Best effort: the owner is going away and cannot wait for the answer. */
        std::vector<Payload> pls(1);
        pls[0].type = PL_DELETE;
        put8(pls[0].body, 1);
        put8(pls[0].body, 0);
        put16(pls[0].body, 0);
        transmit(build_msg(EXCH_INFORMATIONAL, FLAG_INITIATOR, next_msgid_, pls, true));
    }
    remove_kernel();
    if (fd_ >= 0) {
        close(fd_);     /* also leaves the epoll set */
    }
    all_sessions.erase(this);
    pending_sessions.erase(this);
}

void SwuSession::set_pending(bool pending)
{
    if (pending) {
        pending_sessions.insert(this);
    } else {
        pending_.clear();
        pending_sessions.erase(this);
    }
}

void SwuSession::fail(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    error_ = buf;
    WARNING("SWu %s: %s", cfg_.identity.c_str(), buf);
    state_ = SWU_FAILED;
    set_pending(false);
    remove_kernel();
}

int SwuSession::start()
{
    struct addrinfo hints, *res = nullptr;
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    char addr[INET_ADDRSTRLEN];

    if (cfg_.ppk_qkd) {
        /* ETSI GS QKD 014: we are the master SAE. The ePDG fetches the same
         * key from its KME with our SAE ID and the key ID, which is why
         * both go into the PPK_ID. */
        std::string key_id, err;
        if (!swu_qkd_get_key(cfg_.qkd, key_id, cfg_.ppk, err)) {
            fail("no PPK from the KME: %s", err.c_str());
            return -1;
        }
        cfg_.ppk_id = cfg_.qkd.sae + ":" + key_id;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(cfg_.epdg.c_str(), "500", &hints, &res) != 0 || !res) {
        fail("cannot resolve ePDG '%s' (IPv4 only)", cfg_.epdg.c_str());
        return -1;
    }
    inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, addr, sizeof(addr));
    cfg_.epdg = addr;

    /* One socket and source port per UE. IKE_SA_INIT goes to port 500, all
     * later traffic to 4500 (see float_to_natt()), where the same socket also
     * carries this UE's UDP-encapsulated ESP. */
    fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    bool ok = fd_ >= 0;
    if (ok && !cfg_.local_ip.empty()) {
        memset(&local, 0, sizeof(local));
        local.sin_family = AF_INET;
        ok = inet_pton(AF_INET, cfg_.local_ip.c_str(), &local.sin_addr) == 1 &&
             bind(fd_, (struct sockaddr *)&local, sizeof(local)) == 0;
    }
    ok = ok && connect(fd_, res->ai_addr, res->ai_addrlen) == 0 &&
         getsockname(fd_, (struct sockaddr *)&local, &len) == 0;
    freeaddrinfo(res);
    if (!ok) {
        fail("cannot set up the IKE socket: %s", strerror(errno));
        return -1;
    }
    inet_ntop(AF_INET, &local.sin_addr, addr, sizeof(addr));
    outer_local_ = addr;
    outer_port_ = ntohs(local.sin_port);

    if (swu_epfd < 0) {
        swu_epfd = epoll_create1(0);
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = this;
    if (swu_epfd < 0 || epoll_ctl(swu_epfd, EPOLL_CTL_ADD, fd_, &ev) < 0) {
        fail("cannot watch the IKE socket: %s", strerror(errno));
        return -1;
    }

    nonce_i_.resize(32);
    if (RAND_bytes(spi_i_, sizeof(spi_i_)) != 1 ||
        RAND_bytes(nonce_i_.data(), nonce_i_.size()) != 1 ||
        !dh_compute(nullptr, dh_priv_, dh_pub_)) {
        fail("cannot generate IKE key material");
        return -1;
    }

    state_ = SWU_INIT_SENT;
    init_req_ = build_init();
    pending_ = init_req_;
    retrans_count_ = 0;
    retrans_at_ = clock_tick + SWU_RETRANS_MS;
    set_pending(true);
    transmit(pending_);
    return 0;
}

SwuBytes SwuSession::build_init()
{
    std::vector<Payload> pls;
    Payload p;

    if (!cookie_.empty()) {
        p.type = PL_NOTIFY;
        p.body = notify_body(N_COOKIE, cookie_);
        pls.push_back(p);
    }
    p.type = PL_SA;
    p.body = sa_body(false, 0);
    pls.push_back(p);
    p.type = PL_KE;
    p.body.clear();
    put16(p.body, 14);
    put16(p.body, 0);
    put(p.body, dh_pub_);
    pls.push_back(p);
    p.type = PL_NONCE;
    p.body = nonce_i_;
    pls.push_back(p);
    p.type = PL_NOTIFY;
    p.body = notify_body(N_NAT_SRC, nat_hash(spi_i_, outer_local_, outer_port_));
    pls.push_back(p);
    p.body = notify_body(N_NAT_DST, nat_hash(spi_i_, cfg_.epdg, IKE_PORT));
    pls.push_back(p);
    if (!cfg_.ppk_id.empty()) {
        /* RFC 8784 section 3: we have a PPK for this ePDG */
        p.body = notify_body(N_USE_PPK);
        pls.push_back(p);
    }
    return build_msg(EXCH_IKE_SA_INIT, FLAG_INITIATOR, 0, pls, false);
}

SwuBytes SwuSession::build_msg(uint8_t exchange, uint8_t flags, uint32_t msgid,
                               const std::vector<Payload> &pls, bool encrypt)
{
    SwuBytes chain;
    for (size_t i = 0; i < pls.size(); i++) {
        put8(chain, i + 1 < pls.size() ? pls[i + 1].type : 0);
        put8(chain, 0);
        put16(chain, 4 + pls[i].body.size());
        put(chain, pls[i].body);
    }
    uint8_t first = pls.empty() ? 0 : pls[0].type;

    SwuBytes msg;
    put(msg, spi_i_, 8);
    put(msg, spi_r_, 8);
    put8(msg, encrypt ? PL_SK : first);
    put8(msg, 0x20);    /* IKEv2 */
    put8(msg, exchange);
    put8(msg, flags);
    put32(msg, msgid);
    put32(msg, 0);      /* length, below */

    if (!encrypt) {
        put(msg, chain);
    } else {
        /* SK { IV | AES-CBC(payloads | padding | pad length) | ICV } */
        uint8_t iv[16];
        RAND_bytes(iv, sizeof(iv));
        size_t padlen = 15 - (chain.size() % 16);
        chain.resize(chain.size() + padlen, 0);
        put8(chain, padlen);
        SwuBytes enc;
        aes_cbc(true, sk_ei_, iv, chain.data(), chain.size(), enc);
        put8(msg, first);
        put8(msg, 0);
        put16(msg, 4 + 16 + enc.size() + 16);
        put(msg, iv, 16);
        put(msg, enc);
    }

    uint32_t total = msg.size() + (encrypt ? 16 : 0);
    msg[24] = total >> 24;
    msg[25] = total >> 16;
    msg[26] = total >> 8;
    msg[27] = total;
    if (encrypt) {
        SwuBytes icv = hmac256(sk_ai_, msg);
        put(msg, icv.data(), 16);
    }
    return msg;
}

/*
 * Move to UDP 4500 whether or not a NAT was detected (RFC 7296 §2.23 allows
 * it): the ePDG then installs UDP-encapsulated ESP, which is what lets many
 * UEs share one source address, each on its own port.
 */
bool SwuSession::float_to_natt()
{
    struct sockaddr_in dst;
    int encap = UDP_ENCAP_ESPINUDP;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(IKE_NATT_PORT);
    /* Only now: with UDP_ENCAP set, the kernel takes every datagram that does
     * not start with the non-ESP marker for ESP, as port 500 IKE would. */
    natt_ = inet_pton(AF_INET, cfg_.epdg.c_str(), &dst.sin_addr) == 1 &&
            connect(fd_, (struct sockaddr *)&dst, sizeof(dst)) == 0 &&
            setsockopt(fd_, IPPROTO_UDP, UDP_ENCAP, &encap, sizeof(encap)) == 0;
    return natt_;
}

void SwuSession::transmit(const SwuBytes &msg)
{
    SwuBytes dgram(natt_ ? 4 : 0, 0);   /* non-ESP marker (RFC 3948 §2.2) */
    put(dgram, msg);
    if (fd_ >= 0 && send(fd_, dgram.data(), dgram.size(), 0) < 0) {
        WARNING("SWu %s: send to ePDG failed: %s", cfg_.identity.c_str(), strerror(errno));
    }
}

void SwuSession::send_request(uint8_t exchange, const std::vector<Payload> &pls, bool encrypt)
{
    pending_ = build_msg(exchange, FLAG_INITIATOR, next_msgid_, pls, encrypt);
    retrans_count_ = 0;
    retrans_at_ = clock_tick + SWU_RETRANS_MS;
    set_pending(true);
    transmit(pending_);
}

void SwuSession::on_timer()
{
    if (pending_.empty() || clock_tick < retrans_at_) {
        return;
    }
    if (retrans_count_ >= SWU_MAX_RETRANS) {
        if (state_ == SWU_DELETING) {
            /* The ePDG will notice by DPD; our side is gone either way. */
            set_pending(false);
            remove_kernel();
            state_ = SWU_CLOSED;
        } else if (rekey_ == REKEY_CHILD_DELETE || rekey_ == REKEY_IKE_DELETE) {
            /* The rekey itself is done; the ePDG drops what it replaced
             * on its own after a while. The Message ID is used up. */
            set_pending(false);
            next_msgid_++;
            rekey_done();
        } else {
            fail("no response from ePDG %s", cfg_.epdg.c_str());
        }
        return;
    }
    retrans_count_++;
    retrans_at_ = clock_tick + (SWU_RETRANS_MS << retrans_count_);
    transmit(pending_);
}

void SwuSession::on_readable()
{
    uint8_t buf[4096];
    for (int i = 0; i < 16; i++) {
        ssize_t n = recv(fd_, buf, sizeof(buf), 0);
        if (n <= 0) {
            return;
        }
        on_datagram(buf, n);
    }
}

void SwuSession::on_datagram(const uint8_t *data, size_t len)
{
    const uint8_t *msg = data;
    if (natt_) {
        /* NAT keepalive, or not IKE: ESP never gets here (kernel UDP encap) */
        if (len < 4 || get32(data) != 0) {
            return;
        }
        msg += 4;
        len -= 4;
    }
    if (len < IKE_HDR_LEN || memcmp(msg, spi_i_, 8) != 0 || get32(msg + 24) != len) {
        return;
    }
    uint8_t first = msg[16], exchange = msg[18], flags = msg[19];
    uint32_t msgid = get32(msg + 20);

    if (flags & FLAG_RESPONSE) {
        if (!pending_.empty() && msgid == next_msgid_) {
            on_response(exchange, first, msg, len);
        }
    } else {
        on_request(exchange, msgid, first, msg, len);
    }
}

bool SwuSession::decrypt(uint8_t first, const uint8_t *msg, size_t len, std::vector<Payload> &out)
{
    std::vector<std::pair<uint8_t, SwuBytes> > outer, inner;
    if (sk_ar_.empty() || !parse_payloads(first, msg + IKE_HDR_LEN, len - IKE_HDR_LEN, outer) ||
        outer.empty() || outer.back().first != PL_SK) {
        return false;
    }
    /* body = first inner type | IV(16) | ciphertext | ICV(16), and SK is last */
    const SwuBytes &sk = outer.back().second;
    if (sk.size() < 1 + 16 + 16 + 16 || (sk.size() - 1) % 16 != 0) {
        return false;
    }
    SwuBytes icv = hmac256(sk_ar_, msg, len - 16);
    if (CRYPTO_memcmp(icv.data(), msg + len - 16, 16) != 0) {
        return false;
    }
    SwuBytes plain;
    if (!aes_cbc(false, sk_er_, sk.data() + 1, sk.data() + 17, sk.size() - 33, plain) ||
        plain.empty() || (size_t)plain.back() + 1 > plain.size()) {
        return false;
    }
    if (!parse_payloads(sk[0], plain.data(), plain.size() - 1 - plain.back(), inner)) {
        return false;
    }
    for (size_t i = 0; i < inner.size(); i++) {
        Payload p;
        p.type = inner[i].first;
        p.body = inner[i].second;
        out.push_back(p);
    }
    return true;
}

void SwuSession::on_response(uint8_t exchange, uint8_t first, const uint8_t *msg, size_t len)
{
    if (state_ == SWU_INIT_SENT) {
        if (exchange == EXCH_IKE_SA_INIT) {
            handle_init_response(first, msg, len);
        }
        return;
    }

    std::vector<Payload> pls;
    if (!decrypt(first, msg, len, pls)) {
        return;     /* not from the ePDG, or damaged: keep waiting */
    }
    set_pending(false);
    next_msgid_++;

    if (state_ == SWU_DELETING) {
        remove_kernel();
        state_ = SWU_CLOSED;
    } else if (state_ == SWU_REKEYING) {
        handle_rekey_response(pls);
    } else if (exchange == EXCH_IKE_AUTH &&
               (state_ == SWU_AUTH_EAP || state_ == SWU_AUTH_FINAL)) {
        handle_auth_response(pls);
    }
}

void SwuSession::handle_init_response(uint8_t first, const uint8_t *msg, size_t len)
{
    std::vector<std::pair<uint8_t, SwuBytes> > pls;
    SwuBytes ke;

    if (!parse_payloads(first, msg + IKE_HDR_LEN, len - IKE_HDR_LEN, pls)) {
        return;
    }
    for (size_t i = 0; i < pls.size(); i++) {
        const SwuBytes &b = pls[i].second;
        if (pls[i].first == PL_NOTIFY && b.size() >= 4) {
            uint16_t type = get16(b.data() + 2);
            if (type == N_COOKIE && cookie_.empty()) {
                /* RFC 7296 §2.6: repeat the request with the cookie */
                cookie_.assign(b.begin() + 4 + b[1], b.end());
                init_req_ = build_init();
                pending_ = init_req_;
                retrans_count_ = 0;
                retrans_at_ = clock_tick + SWU_RETRANS_MS;
                transmit(pending_);
                return;
            }
            if (type < N_FIRST_STATUS) {
                fail("IKE_SA_INIT rejected by the ePDG (notify %u)", type);
                return;
            }
            if (type == N_USE_PPK && !cfg_.ppk_id.empty()) {
                use_ppk_ = true;
            }
        } else if (pls[i].first == PL_KE && b.size() == 4 + 256 && get16(b.data()) == 14) {
            ke.assign(b.begin() + 4, b.end());
        } else if (pls[i].first == PL_NONCE) {
            nonce_r_ = b;
        }
    }
    SwuBytes shared;
    if (ke.empty() || nonce_r_.size() < 16 || !dh_compute(&ke, dh_priv_, shared)) {
        fail("IKE_SA_INIT response without usable KE/nonce (MODP-2048 expected)");
        return;
    }

    if (!cfg_.ppk_id.empty() && !use_ppk_ && !cfg_.ppk_fallback) {
        /* RFC 8784 section 3: the PPK is mandatory for us */
        fail("the ePDG does not use PPKs (no USE_PPK in IKE_SA_INIT, RFC 8784)");
        return;
    }

    memcpy(spi_r_, msg + 8, 8);
    init_resp_.assign(msg, msg + len);
    if (!float_to_natt()) {
        fail("cannot move the IKE socket to UDP 4500: %s", strerror(errno));
        return;
    }
    derive_ike_keys(shared);
    set_pending(false);
    next_msgid_ = 1;
    state_ = SWU_AUTH_EAP;
    send_auth_first();
}

void SwuSession::derive_ike_keys(const SwuBytes &shared)
{
    /* RFC 7296 §2.14 */
    SwuBytes nonces(nonce_i_);
    put(nonces, nonce_r_);
    SwuBytes skeyseed = hmac256(nonces, shared);
    SwuBytes seed(nonces);
    put(seed, spi_i_, 8);
    put(seed, spi_r_, 8);
    SwuBytes km = swu_prf_plus(skeyseed, seed, 7 * 32);
    SwuBytes *keys[] = { &sk_d_, &sk_ai_, &sk_ar_, &sk_ei_, &sk_er_, &sk_pi_, &sk_pr_ };
    for (int i = 0; i < 7; i++) {
        keys[i]->assign(km.begin() + i * 32, km.begin() + (i + 1) * 32);
    }
}

void SwuSession::send_auth_first()
{
    std::vector<Payload> pls;
    Payload p;

    /* IDi: the NAI (TS 24.302 §7.2.2.1) */
    put8(idi_body_, 3);     /* ID_RFC822_ADDR */
    idi_body_.resize(4, 0);
    put(idi_body_, (const uint8_t *)cfg_.identity.data(), cfg_.identity.size());
    p.type = PL_IDI;
    p.body = idi_body_;
    pls.push_back(p);

    p.type = PL_NOTIFY;
    p.body = notify_body(N_INITIAL_CONTACT);
    pls.push_back(p);

    /* IDr: the APN (TS 24.302 §7.2.2.1) */
    if (!cfg_.apn.empty()) {
        p.type = PL_IDR;
        p.body.clear();
        put8(p.body, 2);    /* ID_FQDN */
        p.body.resize(4, 0);
        put(p.body, (const uint8_t *)cfg_.apn.data(), cfg_.apn.size());
        pls.push_back(p);
    }

    /* CFG_REQUEST: inner address, DNS and P-CSCF (RFC 7651) for each
     * address family wanted. Which INTERNAL_IPx_ADDRESS attributes are there
     * tells the ePDG the PDN type to ask the PGW for (TS 24.302 §7.2.2). */
    bool want4 = cfg_.pdn_type != 2, want6 = cfg_.pdn_type == 2 || cfg_.pdn_type == 3;
    p.type = PL_CP;
    p.body.clear();
    put8(p.body, 1);
    p.body.resize(4, 0);
    static const uint16_t attrs4[] = { 1 /* INTERNAL_IP4_ADDRESS */, 3 /* INTERNAL_IP4_DNS */,
                                       20 /* P_CSCF_IP4_ADDRESS */ };
    static const uint16_t attrs6[] = { 8 /* INTERNAL_IP6_ADDRESS */, 10 /* INTERNAL_IP6_DNS */,
                                       21 /* P_CSCF_IP6_ADDRESS */ };
    for (size_t i = 0; i < 3; i++) {
        if (want4) {
            put16(p.body, attrs4[i]);
            put16(p.body, 0);
        }
    }
    for (size_t i = 0; i < 3; i++) {
        if (want6) {
            put16(p.body, attrs6[i]);
            put16(p.body, 0);
        }
    }
    pls.push_back(p);

    do {
        RAND_bytes((uint8_t *)&child_spi_i_, sizeof(child_spi_i_));
    } while (child_spi_i_ < 256);
    p.type = PL_SA;
    p.body = sa_body(true, child_spi_i_);
    pls.push_back(p);

    /* TSi / TSr: any address of each family wanted (RFC 7296 §3.13.1); the
     * ePDG narrows TSi to the inner addresses */
    p.body = ts_body(want4, want6);
    p.type = PL_TSI;
    pls.push_back(p);
    p.type = PL_TSR;
    pls.push_back(p);

    /* No AUTH payload: we authenticate with EAP, and accept the ePDG doing
     * the same with the MSK instead of a certificate (RFC 5998). */
    p.type = PL_NOTIFY;
    p.body = notify_body(N_EAP_ONLY);
    pls.push_back(p);

    send_request(EXCH_IKE_AUTH, pls, true);
}

SwuBytes SwuSession::auth_octets(bool initiator)
{
    /* RFC 7296 §2.15 */
    SwuBytes octets(initiator ? init_req_ : init_resp_);
    put(octets, initiator ? nonce_r_ : nonce_i_);
    put(octets, hmac256(initiator ? sk_pi_ : sk_pr_, initiator ? idi_body_ : idr_body_));
    return octets;
}

void SwuSession::handle_auth_response(const std::vector<Payload> &pls)
{
    const SwuBytes *eap = nullptr;

    for (size_t i = 0; i < pls.size(); i++) {
        const SwuBytes &b = pls[i].body;
        if (pls[i].type == PL_NOTIFY && b.size() >= 4 && get16(b.data() + 2) < N_FIRST_STATUS) {
            fail("IKE_AUTH rejected by the ePDG (notify %u)", get16(b.data() + 2));
            return;
        } else if (pls[i].type == PL_NOTIFY && b.size() >= 4 &&
                   get16(b.data() + 2) == N_DEVICE_IDENTITY) {
            device_identity_asked_ = true;
        } else if (pls[i].type == PL_IDR) {
            idr_body_ = b;
        } else if (pls[i].type == PL_EAP) {
            eap = &b;
        }
    }

    if (state_ == SWU_AUTH_FINAL) {
        finish_auth(pls);
        return;
    }
    if (!eap) {
        fail("IKE_AUTH response without EAP payload");
        return;
    }

    SwuBytes reply;
    bool success = false;
    if (!handle_eap(*eap, reply, success)) {
        return;
    }
    std::vector<Payload> out(1);
    if (success) {
        /* AUTH = prf(prf(MSK, "Key Pad for IKEv2"), <InitiatorSignedOctets>) */
        static const char pad[] = "Key Pad for IKEv2";
        SwuBytes key = hmac256(msk_, (const uint8_t *)pad, sizeof(pad) - 1);
        SwuBytes no_ppk_auth;
        if (use_ppk_) {
            /* RFC 8784 section 3: with EAP the PPK is named in this last
             * request. From here on SK_d, SK_pi and SK_pr contain it. */
            if (cfg_.ppk_fallback) {
                no_ppk_auth = hmac256(key, auth_octets(true));
            }
            sk_d0_ = sk_d_;
            sk_pi0_ = sk_pi_;
            sk_pr0_ = sk_pr_;
            swu_apply_ppk(cfg_.ppk, sk_d_, sk_pi_, sk_pr_);
        }
        out[0].type = PL_AUTH;
        put8(out[0].body, 2);   /* shared key message integrity code */
        out[0].body.resize(4, 0);
        put(out[0].body, hmac256(key, auth_octets(true)));
        if (use_ppk_) {
            SwuBytes id;
            put8(id, PPK_ID_FIXED);
            put(id, (const uint8_t *)cfg_.ppk_id.data(), cfg_.ppk_id.size());
            Payload n;
            n.type = PL_NOTIFY;
            n.body = notify_body(N_PPK_IDENTITY, id);
            out.push_back(n);
            if (cfg_.ppk_fallback) {
                n.body = notify_body(N_NO_PPK_AUTH, no_ppk_auth);
                out.push_back(n);
            }
        }
        state_ = SWU_AUTH_FINAL;
    } else {
        out[0].type = PL_EAP;
        out[0].body = reply;
    }
    if (device_identity_asked_ && !cfg_.imei.empty()) {
        /* TS 24.302 clause 7.2.2.1: the answer goes into the IKE_AUTH request
         * that follows the ePDG's question. Length, identity type (1 IMEI,
         * 2 IMEISV), then the digits, two per octet, the first in the low
         * half, a last half octet filled with 1111. */
        SwuBytes id;
        const std::string &d = cfg_.imei;
        put16(id, 1 + (d.size() + 1) / 2);
        put8(id, d.size() > 15 ? 2 : 1);
        for (size_t i = 0; i < d.size(); i += 2) {
            uint8_t lo = d[i] - '0', hi = i + 1 < d.size() ? d[i + 1] - '0' : 0x0f;
            put8(id, (hi << 4) | lo);
        }
        Payload n;
        n.type = PL_NOTIFY;
        n.body = notify_body(N_DEVICE_IDENTITY, id);
        out.push_back(n);
        device_identity_asked_ = false;
    }
    send_request(EXCH_IKE_AUTH, out, true);
}

bool SwuSession::handle_eap(const SwuBytes &eap, SwuBytes &reply, bool &success)
{
    if (eap.size() < 4) {
        fail("truncated EAP packet");
        return false;
    }
    uint8_t code = eap[0], id = eap[1];

    if (code == EAP_SUCCESS) {
        if (msk_.empty()) {
            fail("EAP-Success before the AKA challenge");
            return false;
        }
        success = true;
        return true;
    }
    if (code != EAP_REQUEST || eap.size() < 5) {
        fail(code == EAP_FAILURE ? "EAP-Failure from the AAA server (subscriber or keys rejected)"
                                 : "unexpected EAP packet");
        return false;
    }

    const std::string &identity = cfg_.identity;
    uint8_t type = eap[4];
    if (type == EAP_TYPE_IDENTITY) {
        put8(reply, EAP_RESPONSE);
        put8(reply, id);
        put16(reply, 5 + identity.size());
        put8(reply, EAP_TYPE_IDENTITY);
        put(reply, (const uint8_t *)identity.data(), identity.size());
        return true;
    }
    if ((type != EAP_TYPE_AKA_PRIME && type != EAP_TYPE_AKA) || eap.size() < 8) {
        fail("unsupported EAP method %u", type);
        return false;
    }

    switch (eap[5]) {
    case AKA_CHALLENGE:
        return handle_aka_challenge(eap, reply);
    case AKA_IDENTITY: {
        /* AT_*_ID_REQ: answer with the permanent identity */
        size_t padded = (identity.size() + 3) & ~3u;
        put8(reply, EAP_RESPONSE);
        put8(reply, id);
        put16(reply, 8 + 4 + padded);
        put8(reply, type);
        put8(reply, AKA_IDENTITY);
        put16(reply, 0);
        put8(reply, AT_IDENTITY);
        put8(reply, 1 + padded / 4);
        put16(reply, identity.size());
        put(reply, (const uint8_t *)identity.data(), identity.size());
        reply.resize(8 + 4 + padded, 0);
        return true;
    }
    default:
        fail("EAP-AKA subtype %u from the AAA server (12 = notification, i.e. rejected)", eap[5]);
        return false;
    }
}

bool SwuSession::handle_aka_challenge(const SwuBytes &eap, SwuBytes &reply)
{
    const bool prime = eap[4] == EAP_TYPE_AKA_PRIME;
    const uint8_t *rand = nullptr, *autn = nullptr;
    size_t mac_off = 0;
    std::string network_name;
    int kdf = -1;

    for (size_t off = 8; off + 2 <= eap.size();) {
        uint8_t type = eap[off];
        size_t alen = eap[off + 1] * 4;
        if (alen == 0 || off + alen > eap.size()) {
            fail("malformed EAP-AKA attribute");
            return false;
        }
        if (type == AT_RAND && alen == 20) {
            rand = &eap[off + 4];
        } else if (type == AT_AUTN && alen == 20) {
            autn = &eap[off + 4];
        } else if (type == AT_MAC && alen == 20) {
            mac_off = off + 4;
        } else if (type == AT_KDF && alen == 4 && kdf < 0) {
            kdf = get16(&eap[off + 2]);
        } else if (type == AT_KDF_INPUT && alen >= 4 && (size_t)get16(&eap[off + 2]) <= alen - 4) {
            network_name.assign((const char *)&eap[off + 4], get16(&eap[off + 2]));
        }
        off += alen;
    }
    if (!rand || !autn || !mac_off || (prime && (network_name.empty() || kdf != 1))) {
        fail("EAP-AKA challenge lacks RAND, AUTN or MAC (or KDF 1 / KDF_INPUT for AKA')");
        return false;
    }

    /* USIM side of AKA (TS 33.102 §6.3.3), Milenage */
    uint8_t res[16], ck[16], ik[16], ak[6], sqn[6], xmac[8], rnd[16], amf[2];
    memcpy(rnd, rand, 16);
    memcpy(amf, autn + 6, 2);
    f2345(cfg_.k, rnd, res, ck, ik, ak, cfg_.opc, 1);
    for (int i = 0; i < 6; i++) {
        sqn[i] = autn[i] ^ ak[i];
    }
    f1(cfg_.k, rnd, sqn, amf, xmac, cfg_.opc, 1);
    if (CRYPTO_memcmp(xmac, autn + 8, 8) != 0) {
        fail("AUTN does not verify: K/OPc do not match the HSS");
        return false;
    }

    SwuBytes k_aut, msk;
    if (prime) {
        uint8_t ck_prime[16], ik_prime[16];
        SwuAkaPrimeKeys keys;
        swu_aka_prime_ckik(ck, ik, network_name, autn, ck_prime, ik_prime);
        swu_aka_prime_keys(ck_prime, ik_prime, cfg_.identity, keys);
        k_aut.assign(keys.k_aut, keys.k_aut + 32);
        msk.assign(keys.msk, keys.msk + 64);
    } else {
        SwuAkaKeys keys;
        swu_aka_keys(ck, ik, cfg_.identity, keys);
        k_aut.assign(keys.k_aut, keys.k_aut + 16);
        msk.assign(keys.msk, keys.msk + 64);
    }

    /* AT_MAC covers the whole packet with the MAC field zeroed
     * (RFC 4187 §10.15, RFC 5448 §3.4) */
    SwuBytes zeroed(eap);
    memset(&zeroed[mac_off], 0, 16);
    if (CRYPTO_memcmp(aka_mac(prime, k_aut, zeroed).data(), &eap[mac_off], 16) != 0) {
        fail("AT_MAC of the EAP-AKA challenge does not verify (identity or network name differ)");
        return false;
    }
    msk_ = msk;

    put8(reply, EAP_RESPONSE);
    put8(reply, eap[1]);
    put16(reply, 40);
    put8(reply, eap[4]);
    put8(reply, AKA_CHALLENGE);
    put16(reply, 0);
    put8(reply, AT_RES);
    put8(reply, 3);
    put16(reply, 64);       /* RES length in bits */
    put(reply, res, 8);
    put8(reply, AT_MAC);
    put8(reply, 5);
    put16(reply, 0);
    reply.resize(40, 0);
    SwuBytes mac = aka_mac(prime, k_aut, reply);
    memcpy(&reply[24], mac.data(), 16);
    return true;
}

void SwuSession::finish_auth(const std::vector<Payload> &pls)
{
    bool authenticated = false;
    char addr[INET_ADDRSTRLEN];

    if (use_ppk_) {
        /* RFC 8784 section 3: the ePDG confirms the PPK with an empty
         * N(PPK_IDENTITY). Without it the SA has no PPK, which is only
         * acceptable when we offered the fallback. */
        bool confirmed = false;
        for (size_t i = 0; i < pls.size(); i++) {
            const SwuBytes &b = pls[i].body;
            confirmed = confirmed || (pls[i].type == PL_NOTIFY && b.size() >= 4 &&
                                      get16(b.data() + 2) == N_PPK_IDENTITY);
        }
        if (!confirmed && !cfg_.ppk_fallback) {
            fail("the ePDG did not confirm the PPK (no PPK_IDENTITY in IKE_AUTH, RFC 8784)");
            return;
        }
        if (!confirmed) {
            sk_d_ = sk_d0_;
            sk_pi_ = sk_pi0_;
            sk_pr_ = sk_pr0_;
            use_ppk_ = false;
        }
    }

    for (size_t i = 0; i < pls.size(); i++) {
        const SwuBytes &b = pls[i].body;
        if (pls[i].type == PL_AUTH && b.size() == 4 + 32 && b[0] == 2 && !idr_body_.empty()) {
            static const char pad[] = "Key Pad for IKEv2";
            SwuBytes key = hmac256(msk_, (const uint8_t *)pad, sizeof(pad) - 1);
            SwuBytes expect = hmac256(key, auth_octets(false));
            authenticated = CRYPTO_memcmp(expect.data(), b.data() + 4, 32) == 0;
        } else if (pls[i].type == PL_CP && b.size() >= 4 && b[0] == 2 /* CFG_REPLY */) {
            for (size_t off = 4; off + 4 <= b.size();) {
                uint16_t type = get16(&b[off]) & 0x7fff;
                size_t alen = get16(&b[off + 2]);
                if (off + 4 + alen > b.size()) {
                    break;
                }
                bool v4 = type == 1 || type == 20 || type == 16389;
                bool v6 = type == 8 || type == 21 || type == 16390;
                char addr6[INET6_ADDRSTRLEN];
                if (v4 && alen >= 4 && inet_ntop(AF_INET, &b[off + 4], addr, sizeof(addr))) {
                    if (type == 1 && inner_ip_.empty()) {
                        inner_ip_ = addr;
                    } else if (type != 1 && pcscf_.empty()) {
                        /* RFC 7651, or the 3GPP private attribute */
                        pcscf_ = addr;
                    }
                } else if (v6 && alen >= 16 && inet_ntop(AF_INET6, &b[off + 4], addr6, sizeof(addr6))) {
                    /* INTERNAL_IP6_ADDRESS: address and prefix length; the
                     * address is the UE's (prefix and interface identifier
                     * from the PGW) */
                    if (type == 8 && inner_ip6_.empty()) {
                        inner_ip6_ = addr6;
                    } else if (type != 8 && pcscf6_.empty()) {
                        pcscf6_ = addr6;
                    }
                }
                off += 4 + alen;
            }
        } else if (pls[i].type == PL_SA && b.size() >= 12 && b[5] == 3 && b[6] == 4) {
            child_spi_r_ = get32(&b[8]);
        }
    }

    if (!authenticated) {
        fail("ePDG did not prove knowledge of the MSK (AUTH missing or wrong)");
        return;
    }
    if ((inner_ip_.empty() && inner_ip6_.empty()) || !child_spi_r_) {
        fail("ePDG assigned no inner address or no ESP SA");
        return;
    }
    {
        /* SIP uses IPv6 when there is an inner IPv6 address and a P-CSCF
         * for it (GSMA IR.92 prefers IPv6), unless the scenario says which */
        bool can6 = !inner_ip6_.empty(), can4 = !inner_ip_.empty();
        bool use6 = cfg_.sip_family == 6 ? can6 :
                    cfg_.sip_family == 4 ? !can4 :
                    (can6 && !pcscf6_.empty()) || !can4;
        sip_ip_ = use6 ? inner_ip6_ : inner_ip_;
        sip_pcscf_ = use6 ? pcscf6_ : pcscf_;
    }
    if (install_kernel() < 0) {
        fail("cannot install the tunnel in the kernel (CAP_NET_ADMIN?)");
        return;
    }
    state_ = SWU_ESTABLISHED;
    if (!cfg_.ppk_id.empty()) {
        LOG_MSG("SWu %s: %s\n", cfg_.identity.c_str(),
                use_ppk_ ? ("PPK " + cfg_.ppk_id + " in use (RFC 8784)").c_str()
                         : "no PPK in use: the ePDG did not take it (fallback)");
    }
    LOG_MSG("SWu %s: tunnel up (asked for %s), inner IP %s%s%s, P-CSCF %s%s%s, SIP from %s\n", cfg_.identity.c_str(),
            cfg_.pdn_type == 2 ? "IPv6" : cfg_.pdn_type == 3 ? "IPv4v6" : "IPv4",
            inner_ip_.c_str(), !inner_ip_.empty() && !inner_ip6_.empty() ? " and " : "",
            inner_ip6_.c_str(), pcscf_.empty() && pcscf6_.empty() ? "(none)" : pcscf_.c_str(),
            !pcscf_.empty() && !pcscf6_.empty() ? " and " : "", pcscf6_.c_str(), sip_ip_.c_str());
}

/* The pair of tunnel SAs for child_spi_i_ / child_spi_r_ with the keys in
 * rekey_keymat_ (RFC 7296 §2.17: initiator-to-responder keys come first) */
int SwuSession::install_child_sas()
{
    const uint8_t *ei = rekey_keymat_.data(), *ai = ei + 32, *er = ai + 32, *ar = er + 32;
    const char *local = outer_local_.c_str(), *epdg = cfg_.epdg.c_str();

    if (rekey_keymat_.size() != 4 * 32) {
        return -1;
    }
    if (xfrm_add_tunnel_sa(local, epdg, child_spi_r_, reqid_, outer_port_, IKE_NATT_PORT,
                           ei, 256, ai, 256, if_id_) < 0) {
        return -1;
    }
    sa_out_ = true;
    if (xfrm_add_tunnel_sa(epdg, local, child_spi_i_, reqid_, IKE_NATT_PORT, outer_port_,
                           er, 256, ar, 256, if_id_) < 0) {
        return -1;
    }
    sa_in_ = true;
    return 0;
}

int SwuSession::install_kernel()
{
    const char *local = outer_local_.c_str(), *epdg = cfg_.epdg.c_str();

    if (xfrm_init() < 0) {
        return -1;
    }
    /* The reqid ties the policies of this UE to its pair of tunnel SAs. It
     * has to be unique in the kernel, not in this process: several SIPp
     * processes on one host share the kernel, and with a per-process counter
     * the UEs of two processes got the same reqid toward the same ePDG, so
     * half of them sent their traffic through another UE's SA. The SPI the
     * ePDG chose for our outbound SA is unique per ePDG. */
    reqid_ = child_spi_r_;
    /* A session with IPv6 goes through the XFRM interface, both families */
    if_id_ = inner_ip6_.empty() ? 0 : xfrmi_if_id();
    XfrmTunnel tun = { local, epdg, reqid_, if_id_ };

    rekey_keymat_ = swu_child_keymat(sk_d_, SwuBytes(), nonce_i_, nonce_r_);
    int rc = install_child_sas();
    rekey_keymat_.clear();
    if (rc < 0) {
        return -1;
    }
    /* One pair of policies and one local address per inner address; both
     * families share the SA pair (IPv6 in an IPv4 tunnel, RFC 7296 §2.9) */
    if (!inner_ip_.empty()) {
        if (xfrm_add_tunnel_policy(inner_ip_.c_str(), XFRM_POLICY_OUT, &tun) < 0) {
            return -1;
        }
        pol_out_ = true;
        if (xfrm_add_tunnel_policy(inner_ip_.c_str(), XFRM_POLICY_IN, &tun) < 0) {
            return -1;
        }
        pol_in_ = true;
        if (inner_addr(inner_ip_.c_str(), true) < 0) {
            return -1;
        }
        addr_ = true;
        if (if_id_) {
            inner_route(AF_INET, true);
            inner_rule(inner_ip_.c_str(), false);   /* left by a run that crashed */
            if (inner_rule(inner_ip_.c_str(), true) < 0) {
                WARNING("SWu: cannot add the routing rule for the inner address %s", inner_ip_.c_str());
                return -1;
            }
            rule4_ = true;
        }
    }
    if (!inner_ip6_.empty()) {
        if (xfrm_add_tunnel_policy(inner_ip6_.c_str(), XFRM_POLICY_OUT, &tun) < 0) {
            return -1;
        }
        pol6_out_ = true;
        if (xfrm_add_tunnel_policy(inner_ip6_.c_str(), XFRM_POLICY_IN, &tun) < 0) {
            return -1;
        }
        pol6_in_ = true;
        if (inner_addr(inner_ip6_.c_str(), true) < 0) {
            WARNING("SWu: cannot add the inner IPv6 address %s to %s (IPv6 disabled?)",
                    inner_ip6_.c_str(), SWU_INNER_DEV);
            return -1;
        }
        addr6_ = true;
        enable_ipv6_on_outer(outer_local_);
        inner_route(AF_INET6, true);
        inner_rule(inner_ip6_.c_str(), false);      /* left by a run that crashed */
        if (inner_rule(inner_ip6_.c_str(), true) < 0) {
            WARNING("SWu: cannot add the routing rule for the inner IPv6 address %s", inner_ip6_.c_str());
            return -1;
        }
    }
    return 0;
}

void SwuSession::remove_kernel()
{
    const char *local = outer_local_.c_str(), *epdg = cfg_.epdg.c_str();

    if (rule4_) {
        inner_rule(inner_ip_.c_str(), false);
    }
    if (addr_) {
        inner_addr(inner_ip_.c_str(), false);
    }
    if (pol_out_) {
        xfrm_del_tunnel_policy(inner_ip_.c_str(), XFRM_POLICY_OUT, if_id_);
    }
    if (pol_in_) {
        xfrm_del_tunnel_policy(inner_ip_.c_str(), XFRM_POLICY_IN, if_id_);
    }
    if (addr6_) {
        inner_rule(inner_ip6_.c_str(), false);
        inner_addr(inner_ip6_.c_str(), false);
    }
    if (pol6_out_) {
        xfrm_del_tunnel_policy(inner_ip6_.c_str(), XFRM_POLICY_OUT, if_id_);
    }
    if (pol6_in_) {
        xfrm_del_tunnel_policy(inner_ip6_.c_str(), XFRM_POLICY_IN, if_id_);
    }
    xfrm_forget_tunnel(reqid_);
    if (sa_out_) {
        xfrm_del_sa(local, epdg, child_spi_r_, 0);
    }
    if (sa_in_) {
        xfrm_del_sa(epdg, local, child_spi_i_, 0);
    }
    if (old_child_spi_r_) {
        /* a rekey whose Delete was never answered */
        xfrm_del_sa(local, epdg, old_child_spi_r_, 0);
        xfrm_del_sa(epdg, local, old_child_spi_i_, 0);
        old_child_spi_i_ = old_child_spi_r_ = 0;
    }
    addr_ = pol_out_ = pol_in_ = sa_out_ = sa_in_ = false;
    addr6_ = pol6_out_ = pol6_in_ = rule4_ = false;
}

void SwuSession::detach()
{
    if (state_ != SWU_ESTABLISHED) {
        return;
    }
    std::vector<Payload> pls(1);
    pls[0].type = PL_DELETE;
    put8(pls[0].body, 1);   /* the IKE SA, and with it the child SA */
    put8(pls[0].body, 0);
    put16(pls[0].body, 0);
    state_ = SWU_DELETING;
    send_request(EXCH_INFORMATIONAL, pls, true);
}

/* --- rekeying (RFC 7296 §1.3.2, §1.3.3, §2.8) ---------------------------- */

/* A new nonce and, with_ke, a new MODP-2048 key pair; appends Ni and KEi */
bool SwuSession::rekey_material(bool with_ke, std::vector<Payload> &pls)
{
    Payload p;
    SwuBytes pub;

    rekey_nonce_.resize(32);
    rekey_dh_priv_.clear();
    if (RAND_bytes(rekey_nonce_.data(), rekey_nonce_.size()) != 1 ||
        (with_ke && !dh_compute(nullptr, rekey_dh_priv_, pub))) {
        fail("cannot generate key material for the rekey");
        return false;
    }
    p.type = PL_NONCE;
    p.body = rekey_nonce_;
    pls.push_back(p);
    if (with_ke) {
        p.type = PL_KE;
        p.body.clear();
        put16(p.body, 14);
        put16(p.body, 0);
        put(p.body, pub);
        pls.push_back(p);
    }
    return true;
}

void SwuSession::rekey_child(bool pfs)
{
    if (state_ != SWU_ESTABLISHED) {
        return;
    }
    std::vector<Payload> pls;
    Payload p;

    /* N(REKEY_SA): the SA is named by the SPI we receive on */
    p.type = PL_NOTIFY;
    put8(p.body, 3);
    put8(p.body, 4);
    put16(p.body, N_REKEY_SA);
    put32(p.body, child_spi_i_);
    pls.push_back(p);

    do {
        RAND_bytes((uint8_t *)&rekey_child_spi_i_, sizeof(rekey_child_spi_i_));
    } while (rekey_child_spi_i_ < 256 || rekey_child_spi_i_ == child_spi_i_);
    p.type = PL_SA;
    p.body = sa_body(true, rekey_child_spi_i_, pfs);
    pls.push_back(p);
    if (!rekey_material(pfs, pls)) {
        return;
    }
    bool want4 = cfg_.pdn_type != 2, want6 = cfg_.pdn_type == 2 || cfg_.pdn_type == 3;
    p.body = ts_body(want4, want6);
    p.type = PL_TSI;
    pls.push_back(p);
    p.type = PL_TSR;
    pls.push_back(p);

    rekey_ = REKEY_CHILD;
    rekey_pfs_ = pfs;
    state_ = SWU_REKEYING;
    send_request(EXCH_CREATE_CHILD_SA, pls, true);
}

void SwuSession::rekey_ike()
{
    if (state_ != SWU_ESTABLISHED) {
        return;
    }
    std::vector<Payload> pls;
    Payload p;

    if (RAND_bytes(rekey_spi_i_, sizeof(rekey_spi_i_)) != 1) {
        fail("cannot generate key material for the rekey");
        return;
    }
    p.type = PL_SA;
    p.body = sa_body(false, 0, false, rekey_spi_i_);
    pls.push_back(p);
    if (!rekey_material(true, pls)) {
        return;
    }
    rekey_ = REKEY_IKE;
    state_ = SWU_REKEYING;
    send_request(EXCH_CREATE_CHILD_SA, pls, true);
}

void SwuSession::handle_rekey_response(const std::vector<Payload> &pls)
{
    if (rekey_ == REKEY_CHILD_DELETE || rekey_ == REKEY_IKE_DELETE) {
        rekey_done();
        return;
    }

    SwuBytes ke, nonce_r, sa;
    for (size_t i = 0; i < pls.size(); i++) {
        const SwuBytes &b = pls[i].body;
        if (pls[i].type == PL_NOTIFY && b.size() >= 4 && get16(b.data() + 2) < N_FIRST_STATUS) {
            fail("rekey of the %s SA rejected by the ePDG (notify %u)",
                 rekey_ == REKEY_IKE ? "IKE" : "Child", get16(b.data() + 2));
            return;
        } else if (pls[i].type == PL_KE && b.size() == 4 + 256 && get16(b.data()) == 14) {
            ke.assign(b.begin() + 4, b.end());
        } else if (pls[i].type == PL_NONCE) {
            nonce_r = b;
        } else if (pls[i].type == PL_SA) {
            sa = b;
        }
    }
    bool with_ke = rekey_ == REKEY_IKE || rekey_pfs_;
    SwuBytes shared;
    if (nonce_r.size() < 16 || (with_ke && (ke.empty() || !dh_compute(&ke, rekey_dh_priv_, shared)))) {
        fail("rekey response without usable %s", with_ke ? "KE/nonce (MODP-2048 expected)" : "nonce");
        return;
    }

    std::vector<Payload> del(1);
    del[0].type = PL_DELETE;

    if (rekey_ == REKEY_IKE) {
        /* SA body: proposal header (8), then the ePDG's new SPI */
        if (sa.size() < 16 || sa[5] != 1 || sa[6] != 8) {
            fail("IKE SA rekey response without the ePDG's new SPI");
            return;
        }
        memcpy(rekey_spi_r_, &sa[8], 8);
        rekey_keymat_ = swu_rekeyed_ike_keymat(sk_d_, shared, rekey_nonce_, nonce_r,
                                               rekey_spi_i_, rekey_spi_r_);
        /* The old IKE SA goes first, while its keys are still the current
         * ones; rekey_done() then moves to the new IKE SA. */
        put8(del[0].body, 1);
        put8(del[0].body, 0);
        put16(del[0].body, 0);
        rekey_ = REKEY_IKE_DELETE;
    } else {
        if (sa.size() < 12 || sa[5] != 3 || sa[6] != 4) {
            fail("Child SA rekey response without the ePDG's new SPI");
            return;
        }
        old_child_spi_i_ = child_spi_i_;
        old_child_spi_r_ = child_spi_r_;
        child_spi_i_ = rekey_child_spi_i_;
        child_spi_r_ = get32(&sa[8]);
        rekey_keymat_ = swu_child_keymat(sk_d_, shared, rekey_nonce_, nonce_r);
        /* Same reqid: the policies stay, and the kernel sends on the newer SA */
        int rc = install_child_sas();
        rekey_keymat_.clear();
        if (rc < 0) {
            fail("cannot install the rekeyed Child SA in the kernel");
            return;
        }
        /* Delete names the SPI we received on (RFC 7296 §1.4.1) */
        put8(del[0].body, 3);
        put8(del[0].body, 4);
        put16(del[0].body, 1);
        put32(del[0].body, old_child_spi_i_);
        rekey_ = REKEY_CHILD_DELETE;
    }
    send_request(EXCH_INFORMATIONAL, del, true);
}

/* The Delete for the replaced SA is answered, or the ePDG never answered it */
void SwuSession::rekey_done()
{
    if (rekey_ == REKEY_IKE_DELETE) {
        SwuBytes *keys[] = { &sk_d_, &sk_ai_, &sk_ar_, &sk_ei_, &sk_er_, &sk_pi_, &sk_pr_ };
        for (int i = 0; i < 7; i++) {
            keys[i]->assign(rekey_keymat_.begin() + i * 32, rekey_keymat_.begin() + (i + 1) * 32);
        }
        memcpy(spi_i_, rekey_spi_i_, 8);
        memcpy(spi_r_, rekey_spi_r_, 8);
        /* Message IDs start again at 0 in both directions (RFC 7296 §2.2) */
        next_msgid_ = 0;
        last_peer_msgid_ = 0xffffffff;
        last_peer_reply_.clear();
        LOG_MSG("SWu %s: IKE SA rekeyed\n", cfg_.identity.c_str());
    } else {
        const char *local = outer_local_.c_str(), *epdg = cfg_.epdg.c_str();
        xfrm_del_sa(local, epdg, old_child_spi_r_, 0);
        xfrm_del_sa(epdg, local, old_child_spi_i_, 0);
        old_child_spi_i_ = old_child_spi_r_ = 0;
        LOG_MSG("SWu %s: Child SA rekeyed%s\n", cfg_.identity.c_str(),
                rekey_pfs_ ? " with a new key exchange" : "");
    }
    rekey_keymat_.clear();
    rekey_dh_priv_.clear();
    rekey_ = REKEY_NONE;
    state_ = SWU_ESTABLISHED;
}

void SwuSession::on_request(uint8_t exchange, uint32_t msgid, uint8_t first,
                            const uint8_t *msg, size_t len)
{
    if (msgid == last_peer_msgid_ && !last_peer_reply_.empty()) {
        transmit(last_peer_reply_);     /* our answer was lost */
        return;
    }
    std::vector<Payload> pls, reply;
    if (!decrypt(first, msg, len, pls)) {
        return;
    }

    bool deleted = false;
    if (exchange == EXCH_INFORMATIONAL) {
        /* Empty = dead peer detection; Delete = the ePDG ends the tunnel */
        for (size_t i = 0; i < pls.size(); i++) {
            deleted = deleted || pls[i].type == PL_DELETE;
        }
    } else {
        /* CREATE_CHILD_SA from the ePDG: only this side rekeys */
        Payload p;
        p.type = PL_NOTIFY;
        p.body = notify_body(N_NO_ADDITIONAL_SAS);
        reply.push_back(p);
    }
    last_peer_msgid_ = msgid;
    last_peer_reply_ = build_msg(exchange, FLAG_INITIATOR | FLAG_RESPONSE, msgid, reply, true);
    transmit(last_peer_reply_);

    if (deleted) {
        WARNING("SWu %s: tunnel deleted by the ePDG", cfg_.identity.c_str());
        error_ = "tunnel deleted by the ePDG";
        set_pending(false);
        remove_kernel();
        state_ = SWU_CLOSED;
    }
}

void SwuSession::poll_all()
{
    if (all_sessions.empty()) {
        return;
    }
    struct epoll_event ev[64];
    int n;
    do {
        n = epoll_wait(swu_epfd, ev, 64, 0);
        for (int i = 0; i < n; i++) {
            ((SwuSession *)ev[i].data.ptr)->on_readable();
        }
    } while (n == 64);

    if (!pending_sessions.empty()) {
        std::vector<SwuSession *> waiting(pending_sessions.begin(), pending_sessions.end());
        for (size_t i = 0; i < waiting.size(); i++) {
            waiting[i]->on_timer();
        }
    }

    /* NAT keepalives (RFC 3948 section 2.3): one 0xFF byte from the tunnel's
     * UDP port. An idle UE sends nothing else, and without them the state a
     * NAT or stateful firewall holds for the port expires: the ePDG's dead
     * peer detection then no longer reaches the UE and the ePDG deletes the
     * tunnel. Looked at once a second; each tunnel has its own phase. */
    static unsigned long keepalive_scan_at = 0;
    if (swu_keepalive > 0 && clock_tick >= keepalive_scan_at) {
        keepalive_scan_at = clock_tick + 1000;
        const unsigned long interval = (unsigned long)swu_keepalive * 1000;
        static const uint8_t keepalive = 0xff;
        for (std::set<SwuSession *>::iterator it = all_sessions.begin(); it != all_sessions.end(); ++it) {
            SwuSession *s = *it;
            if (s->state_ != SWU_ESTABLISHED || !s->natt_ || s->fd_ < 0) {
                continue;
            }
            if (s->keepalive_at_ == 0) {
                s->keepalive_at_ = clock_tick + (unsigned long)rand() % interval;
            } else if (clock_tick >= s->keepalive_at_) {
                (void)send(s->fd_, &keepalive, 1, 0);
                s->keepalive_at_ = clock_tick + interval;
            }
        }
    }
}

void SwuSession::shutdown_all()
{
    for (std::set<SwuSession *>::iterator it = all_sessions.begin(); it != all_sessions.end(); ++it) {
        SwuSession *s = *it;
        if (s->state_ == SWU_ESTABLISHED) {
            std::vector<Payload> pls(1);
            pls[0].type = PL_DELETE;
            put8(pls[0].body, 1);
            put8(pls[0].body, 0);
            put16(pls[0].body, 0);
            s->transmit(s->build_msg(EXCH_INFORMATIONAL, FLAG_INITIATOR, s->next_msgid_, pls, true));
            s->state_ = SWU_CLOSED;
        }
        s->remove_kernel();
    }
    /* The routes and interface of sessions with IPv6; none if there was none */
    inner_route(AF_INET6, false);
    if (xfrmi_state > 0) {
        inner_route(AF_INET, false);
        xfrmi_link(false);
        xfrmi_state = 0;
    }
}

#ifdef GTEST
#include "gtest/gtest.h"

static SwuBytes unhex(const char *hex)
{
    SwuBytes out;
    for (; hex[0] && hex[1]; hex += 2) {
        unsigned int byte;
        sscanf(hex, "%2x", &byte);
        out.push_back(byte);
    }
    return out;
}

/* RFC 5448 Appendix C: both cases share RAND, AUTN, CK and IK and differ only
 * in the access network name. */
static void aka_prime_vector(const char *network_name, uint8_t ck_prime[16],
                             uint8_t ik_prime[16], SwuAkaPrimeKeys &keys)
{
    SwuBytes autn = unhex("bb52e91c747ac3ab2a5c23d15ee351d5");
    SwuBytes ik = unhex("9744871ad32bf9bbd1dd5ce54e3e2e5a");
    SwuBytes ck = unhex("5349fbe098649f948f5d2e973a81c00f");
    swu_aka_prime_ckik(ck.data(), ik.data(), network_name, autn.data(), ck_prime, ik_prime);
    swu_aka_prime_keys(ck_prime, ik_prime, "0555444333222111", keys);
}

/* The AAA server derives K_aut and the MSK on its own: unless ours are
 * bit-identical, AT_MAC fails and the ePDG rejects our IKE AUTH payload. */
TEST(Swu, AkaPrimeKeysMatchRfc5448Case1) {
    uint8_t ck_prime[16], ik_prime[16];
    SwuAkaPrimeKeys keys;
    aka_prime_vector("WLAN", ck_prime, ik_prime, keys);

    EXPECT_EQ(unhex("0093962d0dd84aa5684b045c9edffa04"), SwuBytes(ck_prime, ck_prime + 16));
    EXPECT_EQ(unhex("ccfc230ca74fcc96c0a5d61164f5a76c"), SwuBytes(ik_prime, ik_prime + 16));
    EXPECT_EQ(unhex("766fa0a6c317174b812d52fbcd11a179"), SwuBytes(keys.k_encr, keys.k_encr + 16));
    EXPECT_EQ(unhex("0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea"),
              SwuBytes(keys.k_aut, keys.k_aut + 32));
    EXPECT_EQ(unhex("cf83aa8bc7e0aced892acc98e76a9b2095b558c7795c7094715cb3393aa7d17a"),
              SwuBytes(keys.k_re, keys.k_re + 32));
    EXPECT_EQ(unhex("67c42d9aa56c1b79e295e3459fc3d187d42be0bf818d3070e362c5e967a4d544"
                    "e8ecfe19358ab3039aff03b7c930588c055babee58a02650b067ec4e9347c75a"),
              SwuBytes(keys.msk, keys.msk + 64));
    EXPECT_EQ(unhex("f861703cd775590e16c7679ea3874ada866311de290764d760cf76df647ea01c"
                    "313f69924bdd7650ca9bac141ea075c4ef9e8029c0e290cdbad5638b63bc23fb"),
              SwuBytes(keys.emsk, keys.emsk + 64));
}

/* The point of AKA' over AKA: keys are bound to the access network name, so
 * a vector issued for one network is useless in another. */
TEST(Swu, AkaPrimeKeysAreBoundToNetworkName) {
    uint8_t ck_prime[16], ik_prime[16];
    SwuAkaPrimeKeys keys;
    aka_prime_vector("HRPD", ck_prime, ik_prime, keys);

    EXPECT_EQ(unhex("3820f0277fa5f77732b1fb1d90c1a0da"), SwuBytes(ck_prime, ck_prime + 16));
    EXPECT_EQ(unhex("db94a0ab557ef6c9ab48619ca05b9a9f"), SwuBytes(ik_prime, ik_prime + 16));
    EXPECT_EQ(unhex("5b4acaef62c6ebb8882b2f3d534c4b35277337a00184f20ff25d224c04be2afd"),
              SwuBytes(keys.k_aut, keys.k_aut + 32));
    EXPECT_EQ(unhex("87b321570117cd6c95ab6c436fb5073ff15cf85505d2bc5bb7355fc21ea8a757"
                    "57e8f86a2b138002e05752913bb43b82f868a96117e91a2d95f526677d572900"),
              SwuBytes(keys.msk, keys.msk + 64));
}

/* EAP-AKA uses the FIPS 186-2 generator, for which RFC 4186 A.5 gives the
 * only published vector. A wrong K_aut or MSK fails AT_MAC or IKE AUTH. */
TEST(Swu, Fips186PrfMatchesRfc4186) {
    SwuBytes mk = unhex("e576d5ca332e9930018bf1baee2763c795b3c712");
    uint8_t out[160];
    swu_fips186_prf(mk.data(), out, sizeof(out));

    EXPECT_EQ(unhex("536e5ebc4465582aa6a8ec9986ebb620"), SwuBytes(out, out + 16));
    EXPECT_EQ(unhex("25af1942efcbf4bc72b3943421f2a974"), SwuBytes(out + 16, out + 32));
    EXPECT_EQ(unhex("39d45aeaf4e30601983e972b6cfd46d1c363773365690d09cd44976b525f47d3"
                    "a60a985e955c53b090b2e4b73719196a402542968fd14a888f46b9a7886e4488"),
              SwuBytes(out + 32, out + 96));
    EXPECT_EQ(unhex("5949eab0fff69d52315c6c634fd14a7f0d52023d56f79698fa6596abeed4f93f"
                    "bb48eb534d985414ceed0d9a8ed33c387c9dfdab92ffbdf240fcecf65a2c93b9"),
              SwuBytes(out + 96, out + 160));
}

/* prf+ feeds every IKE and ESP key: T1 = prf(K, S | 0x01), each further
 * block chains the previous one (RFC 7296 §2.13). */
TEST(Swu, PrfPlusChainsBlocks) {
    SwuBytes key = unhex("000102030405060708090a0b0c0d0e0f");
    SwuBytes seed = unhex("a0a1a2a3");

    SwuBytes in1(seed);
    in1.push_back(1);
    SwuBytes t1 = hmac256(key, in1);
    SwuBytes in2(t1);
    in2.insert(in2.end(), seed.begin(), seed.end());
    in2.push_back(2);
    SwuBytes t2 = hmac256(key, in2);

    SwuBytes out = swu_prf_plus(key, seed, 40);
    ASSERT_EQ(40u, out.size());
    EXPECT_EQ(t1, SwuBytes(out.begin(), out.begin() + 32));
    EXPECT_EQ(SwuBytes(t2.begin(), t2.begin() + 8), SwuBytes(out.begin() + 32, out.end()));
}

/* RFC 8784 has no test vectors. Expected values computed outside SIPp
 * (Python hmac, prf+ per RFC 7296 section 2.13); the ePDG's EUnit tests
 * use the same ones. Both ends must get these three keys from the same
 * PPK, or AUTH fails (SK_pi, SK_pr) or ESP does not decrypt (SK_d). */
TEST(Swu, ApplyPpkMatchesIndependentValues) {
    SwuBytes ppk;
    for (int i = 0x40; i < 0x60; i++) {
        ppk.push_back(i);
    }
    SwuBytes sk_d(32, 1), sk_pi(32, 2), sk_pr(32, 3);
    swu_apply_ppk(ppk, sk_d, sk_pi, sk_pr);
    EXPECT_EQ(unhex("4539995e124c61583b8962f404ae6e56430e90fb78ce720e016b2af73be13afd"), sk_d);
    EXPECT_EQ(unhex("713494150ee9f17b324ee01e50c448d255660c516c9886cca58ca5b26448de1b"), sk_pi);
    EXPECT_EQ(unhex("ce5d24482d6c5e06c64dc66c722e4e222b10194071fd57128d2e008e301f1d3d"), sk_pr);
}

/* Rekeying has no test vectors in RFC 7296. The expected values were
 * computed with Python's hmac, independently of this file. A UE and an ePDG
 * that derive different keys both see the rekey succeed and then cannot
 * read each other: IKE requests time out, or ESP is dropped. */
static void rekey_inputs(SwuBytes &shared, uint8_t spi_i[8], uint8_t spi_r[8])
{
    for (int i = 0; i < 16; i++) {
        shared.push_back(i);
    }
    for (int i = 0; i < 8; i++) {
        spi_i[i] = 0x11 + i;
        spi_r[i] = 0x21 + i;
    }
}

/* RFC 7296 section 2.18: the new IKE SA's keys come from the old SK_d, the
 * new shared secret, the new nonces and the new SPIs */
TEST(Swu, RekeyedIkeKeymatMatchesIndependentValues) {
    SwuBytes shared, sk_d(32, 1), ni(32, 0xa5), nr(32, 0x5a);
    uint8_t spi_i[8], spi_r[8];
    rekey_inputs(shared, spi_i, spi_r);
    SwuBytes km = swu_rekeyed_ike_keymat(sk_d, shared, ni, nr, spi_i, spi_r);
    ASSERT_EQ(7u * 32, km.size());
    EXPECT_EQ(unhex("f0fef63855f9412a48547db45cbcca92cc937b2a5c999a616755c8f7687a2d74"),
              SwuBytes(km.begin(), km.begin() + 32));           /* SK_d */
    EXPECT_EQ(unhex("bb511f75dda2a5fc84aa1dd8f568d592c0b91919dffb9798230aeac7a1ecaf7c"),
              SwuBytes(km.begin() + 192, km.end()));            /* SK_pr */
    /* a swapped SPI pair gives other keys */
    EXPECT_NE(km, swu_rekeyed_ike_keymat(sk_d, shared, ni, nr, spi_r, spi_i));
}

/* RFC 7296 section 2.17: KEYMAT = prf+(SK_d, Ni | Nr), and with a new key
 * exchange prf+(SK_d, g^ir (new) | Ni | Nr) */
TEST(Swu, ChildKeymatMatchesIndependentValues) {
    SwuBytes shared, sk_d(32, 1), ni(32, 0xa5), nr(32, 0x5a);
    uint8_t spi_i[8], spi_r[8];
    rekey_inputs(shared, spi_i, spi_r);
    SwuBytes km = swu_child_keymat(sk_d, SwuBytes(), ni, nr);
    ASSERT_EQ(4u * 32, km.size());
    EXPECT_EQ(unhex("8835991b24e544d621f3cb8347bf415dc76e9da4d4cce5a4e8b3dc859b5d9322"),
              SwuBytes(km.begin(), km.begin() + 32));           /* initiator's encryption key */
    EXPECT_EQ(unhex("b88fce52daae9301af95ac58bbf65afb3a0be5c317ca02641517fcc061693c21"),
              SwuBytes(km.begin() + 96, km.end()));             /* responder's integrity key */
    SwuBytes pfs = swu_child_keymat(sk_d, shared, ni, nr);
    EXPECT_EQ(unhex("121f6344081d7b8529ff844ffe890b69f97137cb83b278a6a686aa1d97085483"),
              SwuBytes(pfs.begin(), pfs.begin() + 32));
    EXPECT_EQ(unhex("4929c42d7367790a2d5e6c236e126bc16e9b3b9642709e43f710c5d5e4bcb025"),
              SwuBytes(pfs.begin() + 96, pfs.end()));
}

/* The key container of ETSI GS QKD 014 clause 6.3, as in its example */
TEST(Swu, QkdKeyContainerGivesKeyAndId) {
    std::string id;
    SwuBytes key;
    ASSERT_TRUE(swu_qkd_parse_key_container(
        "{ \"keys\": [ { \"key_ID\": \"bc490419-7d60-487f-adc1-4ddcc177c139\",\n"
        "   \"key\": \"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=\" } ] }", id, key));
    EXPECT_EQ("bc490419-7d60-487f-adc1-4ddcc177c139", id);
    ASSERT_EQ(32u, key.size());     /* padding is not part of the key */
    EXPECT_EQ(0x40, key[0]);
    EXPECT_EQ(0x5f, key[31]);
}

/* An error body or a truncated answer must not yield a key */
TEST(Swu, QkdKeyContainerRejectsOtherAnswers) {
    std::string id;
    SwuBytes key;
    EXPECT_FALSE(swu_qkd_parse_key_container("{\"message\": \"key data access error\"}", id, key));
    EXPECT_FALSE(swu_qkd_parse_key_container("{\"keys\": [{\"key_ID\": \"x\"}]}", id, key));
    EXPECT_FALSE(swu_qkd_parse_key_container("{\"keys\": [{\"key_ID\": \"x\", \"key\": \"QUJD", id, key));
    EXPECT_FALSE(swu_qkd_parse_key_container("{\"keys\": [{\"key_ID\": \"x\", \"key\": \"QUJ\"}]}", id, key));
}

/* The SAE ID is a URL path segment (clause 5.3: "URL-encoded SAE ID") */
TEST(Swu, QkdSaeIdIsUrlEncoded) {
    EXPECT_EQ("epdg-1.example_a", swu_qkd_url_encode("epdg-1.example_a"));
    EXPECT_EQ("sae%2F1%20x", swu_qkd_url_encode("sae/1 x"));
}

TEST(Swu, UnhexRejectsBadInput) {
    SwuBytes out;
    EXPECT_TRUE(swu_unhex("00ff10", out));
    EXPECT_EQ(unhex("00ff10"), out);
    EXPECT_FALSE(swu_unhex("0", out));
    EXPECT_FALSE(swu_unhex("zz", out));
}
#endif /* GTEST */

#endif /* USE_SWU */
