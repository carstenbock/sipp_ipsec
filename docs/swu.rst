VoWiFi (SWu) Support
====================

SIPp can emulate a UE on untrusted WLAN access: before any SIP is sent,
a call builds an IKEv2 tunnel to an ePDG (SWu, 3GPP TS 24.302 and
TS 33.402), authenticated with EAP-AKA' (RFC 5448) or EAP-AKA
(RFC 4187). The ePDG assigns the UE's IP address and names the P-CSCF;
the IMS registration, including its own IPSec (see :doc:`ipsec`), then
runs inside the tunnel.

The feature is built whenever SIPp is built with ``-DUSE_IPSEC=ON``
against OpenSSL (not wolfSSL). At runtime it needs root or
``CAP_NET_ADMIN``, as the tunnel is installed in the Linux kernel
(XFRM).


Usage
`````

Two scenario actions and one option:

``-swu_epdg <host>``
    The ePDG, as IPv4 address or host name.

``-swu_imei <digits>``
    The IMEI (15 digits) or IMEISV (16 digits) the UEs give an ePDG that asks
    for the device identity during IKE_AUTH (``DEVICE_IDENTITY``, 3GPP
    TS 24.302 clause 8.2.9.2). Without it such a question is not answered.

``-swu_keepalive <seconds>``
    Interval of the NAT keepalives (RFC 3948 section 2.3) each tunnel sends
    from its UDP port, default 20, ``0`` for none. An idle UE sends nothing
    else; without them a NAT or stateful firewall on the path forgets the
    port, the ePDG's dead peer detection no longer reaches the UE and the
    ePDG deletes the tunnel (seen as a re-REGISTER that is never answered).

``<swu_attach identity="..." k="..." opc="..." apn="ims"/>``
    Builds the tunnel. It must be the first step of a call, inside a
    ``<nop>``; the call waits there until the tunnel is up and fails if
    it cannot be built. All attributes may use keywords such as
    ``[field0]``. ``k`` and ``opc`` are 32 hex digits each; ``apn``
    defaults to ``ims``. ``pdn_type`` (``ipv4``, ``ipv6`` or ``ipv4v6``,
    default ``ipv4``) says which inner addresses to ask for, and
    ``sip_family`` (``ipv4`` or ``ipv6``) which of two SIP uses.

    Post-quantum preshared key (RFC 8784), optional: ``ppk_id`` and
    ``ppk`` (hex, 32 bytes or more) give a static key and the identifier
    sent as ``PPK_ID_FIXED``. ``ppk_source="qkd014"`` fetches the key
    from a QKD key management entity instead, see below.
    ``ppk_fallback="true"`` makes the key optional: the UE also sends
    ``NO_PPK_AUTH`` and accepts a tunnel without the key. Without it the
    attach fails when the ePDG does not answer ``USE_PPK`` in
    IKE_SA_INIT or does not confirm the key with ``PPK_IDENTITY``.

``-swu_qkd_kme <https://host[:port]>``, ``-swu_qkd_sae <id>``, ``-swu_qkd_epdg_sae <id>``, ``-swu_qkd_cert <pem>``, ``-swu_qkd_key <pem>``, ``-swu_qkd_ca <pem>``
    For ``ppk_source="qkd014"``: the KME, SIPp's own SAE ID and the
    ePDG's, and the files for the mutual TLS to the KME. Before each
    attach SIPp asks the KME for one 256-bit key for the ePDG's SAE
    (ETSI GS QKD 014 V1.1.1, "Get key", ``POST
    /api/v1/keys/<ePDG SAE ID>/enc_keys``) and sends ``<own SAE
    ID>:<key ID>`` as PPK_ID, from which the ePDG fetches the same key
    at its KME. That format is a convention between SIPp and the ePDG;
    the specifications leave it open. The request blocks SIPp until the
    KME answers (5 s per read), so this is for functional tests.

``<swu_rekey sa="child|ike" pfs="true|false"/>``
    Rekeys the tunnel's Child SA (the default) or its IKE SA with a
    ``CREATE_CHILD_SA`` exchange (RFC 7296 sections 1.3.2, 1.3.3 and
    2.8), then deletes what was replaced, and waits for both answers.
    ``pfs="true"`` gives the new Child SA its own MODP-2048 key
    exchange; an IKE SA rekey always has one. The new Child SA takes
    over in the kernel without a gap: both SA pairs exist until the
    old one is deleted. After an IKE SA rekey the Message IDs start
    at 0 again; a PPK stays in effect, since the new keys come from
    the old ``SK_d``. The call fails when the ePDG rejects the rekey
    or does not answer the ``CREATE_CHILD_SA``. An unanswered Delete
    for the replaced SA does not fail it. SIPp rekeys only when the
    scenario says so (there are no lifetimes), and it answers a
    ``CREATE_CHILD_SA`` request of the ePDG with
    ``NO_ADDITIONAL_SAS``.

``<swu_detach/>``
    Sends the IKE Delete and waits for the answer. A call that ends
    without it deletes its tunnel as well, without waiting.

The identity is the NAI of TS 23.003 section 19.3.2. Its first digit
selects the EAP method at the AAA server:
``6<IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`` for EAP-AKA',
``0<IMSI>@...`` for EAP-AKA.

Once attached, these keywords are per call:

================  ====================================================
``[local_ip]``    the inner address assigned by the ePDG
``[media_ip]``    the same inner address
``[remote_ip]``   the P-CSCF named by the ePDG; the ``remote_host`` of
                  the command line is used only if it names none
================  ====================================================

``-t un`` (one UDP socket per call) is required, because every UE has
its own source address. ``-i`` is the outer (WLAN side) address.


Media
`````

RTP follows the call into its tunnel:

* ``play_pcap_audio`` / ``play_pcap_video`` / ``play_dtmf`` send from the
  call's inner address, the one ``[media_ip]`` wrote into the SDP, so the
  packets match the tunnel policy and leave through the SWu tunnel. Use
  ``[auto_media_port]`` to give every call its own port.
* With ``-rtp_echo`` and ``-swu_epdg`` the echo sockets listen on every
  local address instead of the process-wide media address, and each
  packet is echoed from the address it arrived on. All UEs can therefore
  advertise the same ``[media_port]``, each with its own inner address.

Scenarios: ``vowifi_uac.xml`` (MO call with PCAP audio) and
``vowifi_uas.xml`` (MT call with RTP echo), next to
``vowifi_register.xml``.

Example, with ``users.csv`` holding ``<imsi>;<K>;<OPc>`` per line::

    sudo ./sipp -sf sipp_scenarios/vowifi_register.xml \
        -swu_epdg 192.0.2.10 -ipsec -t un -inf users.csv \
        -key eap_prefix 6 \
        -key domain ims.mnc001.mcc001.3gppnetwork.org \
        -key nai_realm nai.epc.mnc001.mcc001.3gppnetwork.org \
        -key wlan_node_id 001122334455 \
        192.0.2.20:5060


How it works
````````````

* IKE_SA_INIT goes to UDP 500, everything after it to UDP 4500, from
  one socket and source port per UE. ESP is always UDP-encapsulated
  (RFC 3948), so any number of UEs can share one source address.
* One proposal is offered: AES-CBC-256, HMAC-SHA2-256-128,
  PRF-HMAC-SHA2-256, MODP-2048, for IKE and ESP alike.
* The UE offers ``EAP_ONLY_AUTHENTICATION`` (RFC 5998). The ePDG is
  authenticated by the AUTH payload computed from the EAP MSK, which is
  verified; a certificate it sends is not validated.
* The USIM is emulated with Milenage. The AUTN MAC is verified, the
  sequence number is not, so no resynchronisation is ever triggered.
* The inner address is added to ``lo``. A policy "everything from the
  inner address" sends traffic into the tunnel; the port-specific
  policies of the IMS IPSec carry a second, tunnel-mode template, which
  is what nests the IMS transport-mode ESP inside the tunnel ESP. With
  two separate policies the kernel would apply only the more specific
  one and send the IMS ESP out untunnelled.


IPv6 inner addresses
````````````````````

With ``pdn_type="ipv6"`` or ``"ipv4v6"`` the CFG_REQUEST asks for
INTERNAL_IP6_ADDRESS, INTERNAL_IP6_DNS and P_CSCF_IP6_ADDRESS, alone or
next to their IPv4 counterparts, and the traffic selectors cover IPv6.
An ePDG derives the PDN type it asks the PGW for from that. Both
families share the one pair of ESP SAs (IPv6 inside the IPv4 tunnel).

SIP runs over IPv6 if the ePDG named an IPv6 P-CSCF, over IPv4 otherwise;
``sip_family`` overrides the choice. A UE with only an IPv6 address needs
an IPv6 P-CSCF, from the ePDG or on the command line.

The host needs IPv6 for this, in two places SIPp takes care of where it
can: every inner IPv6 address gets a routing rule of its own (a host
without IPv6 connectivity has no route the IPsec policy could apply to),
and IPv6 is switched on for the interface with the outer address, where
decrypted packets count as received. The second needs a writable
``/proc/sys``: in Docker that is ``--privileged``, as the default bridge
network creates its interfaces with IPv6 disabled; SIPp warns when it
cannot do it.

A session with an IPv6 address does not use the nested policies of the
section above. Each SIPp process creates an XFRM interface
``sippswu<n>`` (if_id ``<n>``, MTU 1280, ``<n>`` = 21000 + pid mod 1000);
the tunnel SAs and policies of such a session carry its if_id, every
inner address of the session (IPv6 and, with ``ipv4v6``, IPv4) gets a
routing rule to table ``<n>``, whose default routes lead through the
interface, and the IMS IPSec policies keep only their transport-mode
template. A protected datagram is then fragmented to the interface's MTU
before it enters the tunnel, as on a phone. With the nested policies
Linux does not fragment before a transport-mode transform, so a
protected IPv6 REGISTER of about 1,800 bytes left as one inner packet
that the ePDG could not forward to a P-CSCF on another node (IPv6
routers do not fragment). IPv4-only sessions keep the nested policies.
Without the ``xfrm_interface`` kernel module SIPp warns and falls back to
the nested policies.


Limitations
```````````

* The outer address (IKE and ESP to the ePDG) is IPv4. The inner address
  may be IPv4, IPv6 or both, see below.
* SIP over UDP only. The IMS IPSec SAs cover TCP too, so a P-CSCF that
  tries TCP toward the UE's protected server port is refused by the
  kernel and can fall back to UDP; SIPp does not accept such a connection.
* A PPK (RFC 8784) is applied to the one proposal SIPp offers (AES-CBC-256,
  HMAC-SHA2-256). Only ``PPK_ID_FIXED``. The KME's answer is read with a
  minimal JSON reader that expects the key container of ETSI GS QKD 014.
* No rekeying: a ``CREATE_CHILD_SA`` from the ePDG is refused, so a
  call cannot outlive the SA lifetime. No MOBIKE.
* The ``rtp_stream`` actions (SIPp's built-in RTP streaming) are not
  tunnel-aware; use PCAP play or ``-rtp_echo``.
* Large messages depend on the path: SIP goes over UDP, so an INVITE of
  a few kilobytes is IP-fragmented. An ePDG that fragments after
  encryption sends fragments of ESP-in-UDP packets, which a NAT in front
  of the SIPp host may drop (seen as an MT call that never rings).
* IP fragmentation is left to the kernel; large SIP messages are
  fragmented inside the tunnel.


Troubleshooting
```````````````

Attach failures are logged with ``-trace_err`` as
``SWu <identity>: <reason>``. Common ones:

``no response from ePDG``
    Nothing came back for IKE_SA_INIT: wrong address, or UDP 500/4500
    filtered.

``EAP-Failure from the AAA server``
    The subscriber is unknown to the HSS for this identity, or not
    allowed on the APN.

``AUTN does not verify``
    ``k`` / ``opc`` differ from what the HSS holds.

``IKE_AUTH rejected by the ePDG (notify N)``
    The ePDG refused after authentication, typically because the PGW
    rejected the session; see the ePDG log.

To check the kernel state of a running test::

    ip xfrm state          # 2 tunnel SAs + 4 IMS SAs per registered UE
    ip xfrm policy         # 2 tunnel + 4 IMS policies per UE
    ip addr show lo        # inner addresses
    ip -d link show type xfrm   # sessions with IPv6: the XFRM interface
