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
 *  IPSec Manager for VoLTE / IMS (3GPP TS 33.203).
 */

#ifdef USE_IPSEC

#include "sipp.hpp"
#include "ipsec_manager.hpp"
#include "ipsec_port_pool.hpp"
#include "xfrm_netlink.hpp"

#include <cstring>
#include <cstdlib>
#include <ctime>
#include <netinet/in.h>
#include <sys/socket.h>
#include <linux/xfrm.h>
#include <unistd.h>

/* Global IPSec configuration is defined in sipp.hpp via MAYBE_EXTERN */

static bool spi_seeded = false;

IPSecManager::IPSecManager() : initialized_(false) {}

IPSecManager::~IPSecManager()
{
    /* The XFRM netlink socket is shared by all calls and stays open:
     * closing it here made every other call's teardown fail with "XFRM
     * netlink not initialized", leaving its SAs and policies in the kernel. */
}

int IPSecManager::init()
{
    if (initialized_)
        return 0;

    int ret = xfrm_init();
    if (ret == 0)
        initialized_ = true;
    return ret;
}

uint32_t IPSecManager::generate_spi()
{
    if (!spi_seeded) {
        srand(time(nullptr) ^ getpid());
        spi_seeded = true;
    }
    /* SPI must be > 255 per RFC 4303 */
    return (uint32_t)(rand() % 0xFFFF0000) + 256;
}

/* One pool per process: all calls of this SIPp instance share the source IP
 * set by -i, so their protected ports must not overlap. */
static IPSecPortPool *port_pool = nullptr;

static IPSecPortPool &ipsec_port_pool()
{
    if (!port_pool) {
        if (ipsec_port_min < 1 || ipsec_port_max > 65535 || ipsec_port_min >= ipsec_port_max) {
            ERROR("Invalid IPSec port range %d-%d (need 1 <= ipsec_port_min < ipsec_port_max <= 65535)",
                  ipsec_port_min, ipsec_port_max);
        }
        port_pool = new IPSecPortPool((uint16_t)ipsec_port_min, (uint16_t)ipsec_port_max);
    }
    return *port_pool;
}

int IPSecManager::allocate_local_params(IPSecParams &params, uint16_t port_c, uint16_t port_s)
{
    memset(&params, 0, sizeof(params));

    params.spi_uc = generate_spi();
    params.spi_us = generate_spi();

    /* Ensure SPIs are distinct */
    while (params.spi_us == params.spi_uc)
        params.spi_us = generate_spi();

    if (port_c != 0) {
        params.port_uc = port_c;
    } else {
        params.port_uc = ipsec_port_pool().acquire();
        params.pooled_uc = true;
    }

    if (port_s != 0) {
        params.port_us = port_s;
    } else {
        params.port_us = ipsec_port_pool().acquire();
        params.pooled_us = true;
    }

    if (params.port_uc == 0 || params.port_us == 0) {
        WARNING("IPSec port pool %d-%d exhausted (%zu ports in use)",
                ipsec_port_min, ipsec_port_max, ipsec_port_pool().in_use());
        release_local_ports(params);
        return -1;
    }

    /* Set default algorithms */
    strncpy(params.algos.aalg, ipsec_aalg, sizeof(params.algos.aalg) - 1);
    strncpy(params.algos.ealg, ipsec_ealg, sizeof(params.algos.ealg) - 1);

    params.state = IPSEC_STATE_PARAMS_ALLOCATED;
    return 0;
}

void IPSecManager::release_local_ports(IPSecParams &params)
{
    if (params.pooled_uc && params.port_uc != 0)
        ipsec_port_pool().release(params.port_uc);
    if (params.pooled_us && params.port_us != 0)
        ipsec_port_pool().release(params.port_us);
    params.pooled_uc = false;
    params.pooled_us = false;
}

void IPSecManager::set_keys(IPSecParams &params, const unsigned char *ck, const unsigned char *ik)
{
    memcpy(params.ck, ck, 16);
    memcpy(params.ik, ik, 16);
}

const char *IPSecManager::aalg_to_xfrm(const char *aalg_3gpp)
{
    if (!aalg_3gpp)
        return XFRM_AALG_HMAC_SHA1;
    if (strcasecmp(aalg_3gpp, "hmac-sha-1-96") == 0)
        return XFRM_AALG_HMAC_SHA1;
    if (strcasecmp(aalg_3gpp, "hmac-md5-96") == 0)
        return XFRM_AALG_HMAC_MD5;
    return XFRM_AALG_HMAC_SHA1;
}

const char *IPSecManager::ealg_to_xfrm(const char *ealg_3gpp)
{
    if (!ealg_3gpp)
        return XFRM_EALG_NULL;
    if (strcasecmp(ealg_3gpp, "aes-cbc") == 0)
        return XFRM_EALG_AES_CBC;
    if (strcasecmp(ealg_3gpp, "des-ede3-cbc") == 0)
        return XFRM_EALG_DES3;
    if (strcasecmp(ealg_3gpp, "null") == 0)
        return XFRM_EALG_NULL;
    return XFRM_EALG_NULL;
}

int IPSecManager::aalg_key_bits(const char *aalg_3gpp)
{
    if (!aalg_3gpp)
        return XFRM_AALG_SHA1_KEY_BITS;
    if (strcasecmp(aalg_3gpp, "hmac-sha-1-96") == 0)
        return XFRM_AALG_SHA1_KEY_BITS;
    if (strcasecmp(aalg_3gpp, "hmac-md5-96") == 0)
        return 128;
    return XFRM_AALG_SHA1_KEY_BITS;
}

int IPSecManager::ealg_key_bits(const char *ealg_3gpp)
{
    if (!ealg_3gpp)
        return XFRM_EALG_NULL_KEY_BITS;
    if (strcasecmp(ealg_3gpp, "aes-cbc") == 0)
        return XFRM_EALG_AES128_KEY_BITS;
    if (strcasecmp(ealg_3gpp, "des-ede3-cbc") == 0)
        return XFRM_EALG_DES3_KEY_BITS;
    if (strcasecmp(ealg_3gpp, "null") == 0)
        return XFRM_EALG_NULL_KEY_BITS;
    return XFRM_EALG_NULL_KEY_BITS;
}

int IPSecManager::setup_sa_pair(const IPSecParams &params,
                                const char *src, const char *dst,
                                uint16_t src_port, uint16_t dst_port,
                                uint32_t spi)
{
    const char *xfrm_aalg = aalg_to_xfrm(params.algos.aalg);
    const char *xfrm_ealg = ealg_to_xfrm(params.algos.ealg);
    int aalg_bits = aalg_key_bits(params.algos.aalg);
    int ealg_bits = ealg_key_bits(params.algos.ealg);

    /*
     * For HMAC-SHA1-96, the kernel expects a 160-bit (20-byte) key.
     * IK from AKA is 128 bits (16 bytes). We zero-pad to 20 bytes.
     */
    unsigned char aalg_key[XFRM_IK_PADDED_LEN];
    memset(aalg_key, 0, sizeof(aalg_key));
    memcpy(aalg_key, params.ik, 16);

    const unsigned char *ealg_key_ptr = nullptr;
    if (ealg_bits > 0)
        ealg_key_ptr = params.ck;

    return xfrm_add_sa(src, dst, spi, src_port, dst_port, params.proto,
                       xfrm_aalg, aalg_key, aalg_bits,
                       xfrm_ealg, ealg_key_ptr, ealg_bits);
}

int IPSecManager::setup_policy_pair(const IPSecParams &params,
                                    const char *src, const char *dst,
                                    uint16_t src_port, uint16_t dst_port,
                                    uint32_t spi, int dir)
{
    XfrmTunnel outer = { params.tun_local, params.tun_remote, params.tun_reqid };
    return xfrm_add_policy(src, dst, src_port, dst_port, params.proto,
                           dir, spi, src, dst,
                           params.tun_reqid ? &outer : nullptr);
}

int IPSecManager::setup_security_associations(IPSecParams &params)
{
    if (!initialized_) {
        WARNING("IPSecManager not initialized");
        return -1;
    }

    if (params.state < IPSEC_STATE_PARAMS_ALLOCATED) {
        WARNING("IPSec params not allocated");
        return -1;
    }

    const char *local = params.local_ip;
    const char *remote = params.remote_ip;

    LOG_MSG("Setting up IPSec SAs: local=%s ports=%d/%d, remote=%s ports=%d/%d\n",
            local, params.port_uc, params.port_us,
            remote, params.port_pc, params.port_ps);

    /*
     * SA 1: UE:port_uc -> P-CSCF:port_ps  (outbound client to server)
     * The P-CSCF allocated spi_ps for traffic arriving at its server port.
     */
    if (setup_sa_pair(params, local, remote, params.port_uc, params.port_ps, params.spi_ps) < 0) {
        WARNING("Failed to create SA: UE:port_uc -> P-CSCF:port_ps");
        return -1;
    }

    /* Policy for SA 1: outbound */
    if (setup_policy_pair(params, local, remote, params.port_uc, params.port_ps,
                          params.spi_ps, XFRM_POLICY_OUT) < 0) {
        WARNING("Failed to create policy: UE:port_uc -> P-CSCF:port_ps (out)");
        return -1;
    }

    /*
     * SA 2: P-CSCF -> UE:port_uc  (inbound, responses from server)
     * The UE allocated spi_uc for traffic arriving at its client port.
     * SA lookup is by SPI, so the remote source port stays out of the
     * selector. NO inbound policy is installed for this direction: a
     * policy would silently drop any response the P-CSCF sends
     * unprotected (its tunnel can be down while the signaling still
     * flows), and with no policy both ESP-decapsulated and plaintext
     * inbound packets are accepted.
     */
    if (setup_sa_pair(params, remote, local, 0, params.port_uc, params.spi_uc) < 0) {
        WARNING("Failed to create SA: P-CSCF -> UE:port_uc");
        return -1;
    }

    /*
     * SA 3: P-CSCF -> UE:port_us  (inbound requests from P-CSCF, e.g. MT
     * INVITE). The UE allocated spi_us for traffic arriving at its server
     * port; remote sport is wildcarded and, like SA 2, no inbound policy.
     */
    if (setup_sa_pair(params, remote, local, 0, params.port_us, params.spi_us) < 0) {
        WARNING("Failed to create SA: P-CSCF -> UE:port_us");
        return -1;
    }

    /*
     * SA 4: UE:port_us -> P-CSCF:port_pc  (outbound responses from UE server)
     * The P-CSCF allocated spi_pc for traffic arriving at its client port.
     */
    if (setup_sa_pair(params, local, remote, params.port_us, params.port_pc, params.spi_pc) < 0) {
        WARNING("Failed to create SA: UE:port_us -> P-CSCF:port_pc");
        return -1;
    }

    /* Policy for SA 4: outbound */
    if (setup_policy_pair(params, local, remote, params.port_us, params.port_pc,
                          params.spi_pc, XFRM_POLICY_OUT) < 0) {
        WARNING("Failed to create policy: UE:port_us -> P-CSCF:port_pc (out)");
        return -1;
    }

    params.state = IPSEC_STATE_SA_ESTABLISHED;
    LOG_MSG("IPSec SAs established successfully (4 SAs + 2 outbound policies; no inbound policies: unprotected P-CSCF replies must pass)\n");
    return 0;
}

int IPSecManager::teardown_security_associations(IPSecParams &params)
{
    if (!initialized_)
        return -1;

    /* Best effort regardless of state: a setup that failed part way can
     * still have created some entries, and anything left behind poisons a
     * later registration with the same ports (the P-CSCF reuses its small
     * SPI values). Missing entries are tolerated. Skip when no Security-
     * Server was parsed yet: the remote IP would be empty. */
    if (params.state < IPSEC_STATE_PARAMS_ALLOCATED || !params.remote_ip[0])
        return 0;

    const char *local = params.local_ip;
    const char *remote = params.remote_ip;
    int errors = 0;

    LOG_MSG("Tearing down IPSec SAs\n");

    /* Delete policies first, then SAs. Only the two outbound policies exist
     * (see setup_security_associations: no inbound policies are installed). */
    errors += (xfrm_del_policy(local, remote, params.port_uc, params.port_ps, params.proto, XFRM_POLICY_OUT) < 0);
    errors += (xfrm_del_policy(local, remote, params.port_us, params.port_pc, params.proto, XFRM_POLICY_OUT) < 0);

    errors += (xfrm_del_sa(local, remote, params.spi_ps, params.proto) < 0);
    errors += (xfrm_del_sa(remote, local, params.spi_uc, params.proto) < 0);
    errors += (xfrm_del_sa(remote, local, params.spi_us, params.proto) < 0);
    errors += (xfrm_del_sa(local, remote, params.spi_pc, params.proto) < 0);

    params.state = IPSEC_STATE_TORN_DOWN;

    if (errors > 0) {
        WARNING("Some IPSec SAs/policies could not be removed (%d errors)", errors);
        return -1;
    }

    LOG_MSG("IPSec SAs torn down successfully\n");
    return 0;
}

#endif /* USE_IPSEC */
