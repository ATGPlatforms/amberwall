# amberwall take-over script
# board: hAP ax^3
# schema: 3
# managed by amberwall - do not edit by hand
/user add name=amberwall disabled=no group=full password="aw-test-password" comment=aw:user:amberwall
/user/ssh-keys remove [find user=amberwall info=amberwall]
/user/ssh-keys import public-key-file=amberwall.pub user=amberwall
/user set admin password="admin-test-password"
/interface/list add name=WAN comment=aw:net:list:wan
/interface/list add name=LAN comment=aw:net:list:lan
/interface/list add name=GUEST comment=aw:net:list:guest
/interface/list add name=VPN comment=aw:net:list:vpn
/interface/bridge add name=bridge disabled=no comment=aw:net:bridge
/interface/list/member add disabled=no interface=bridge list=LAN comment=aw:net:member:lan:bridge
/interface/list/member add disabled=no interface=ether1 list=WAN comment=aw:net:member:wan:ether1
/interface/bridge/port add bridge=bridge disabled=no interface=ether2 pvid=1 comment=aw:net:main:port:ether2
/interface/bridge/port add bridge=bridge disabled=no interface=ether3 pvid=1 comment=aw:net:main:port:ether3
/interface/bridge/port add bridge=bridge disabled=no interface=ether4 pvid=1 comment=aw:net:main:port:ether4
/interface/bridge/port add bridge=bridge disabled=no interface=ether5 pvid=1 comment=aw:net:main:port:ether5
/ip/address add address=192.168.88.1/24 disabled=no interface=bridge comment=aw:net:main:address
/ip/pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.254 comment=aw:net:main:pool
/ip/dhcp-server add name=aw-dhcp-main address-lists=aw-net-main address-pool=aw-pool-main disabled=no interface=bridge lease-time=1d comment=aw:net:main:dhcp
/ip/dhcp-server/network add address=192.168.88.0/24 dns-server=192.168.88.1 gateway=192.168.88.1 ntp-server=192.168.88.1 comment=aw:net:main:dhcp-net
/ip/dhcp-server/lease add address=192.168.88.50 address-lists="" disabled=no mac-address=AA:BB:CC:DD:EE:FF server=aw-dhcp-main comment=aw:dev:kids-ipad:lease
/ip/dhcp-server/lease add address=192.168.88.51 address-lists="" disabled=no mac-address=AA:BB:CC:DD:EE:01 server=aw-dhcp-main comment=aw:dev:old-tv:lease
/ip/firewall/address-list add address=192.168.88.10 disabled=no list=aw-mgmt comment=aw:fw:mgmt:host
/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN src-address-list=aw-mgmt comment=aw:fw:in:mgmt
/ip/firewall/filter add chain=input action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:in:established
/ip/firewall/filter add chain=input action=drop connection-state=invalid disabled=no comment=aw:fw:in:invalid
/ip/firewall/filter add chain=input action=accept disabled=no protocol=icmp comment=aw:fw:in:icmp
/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN comment=aw:fw:in:lan
/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=VPN comment=aw:fw:in:vpn
/ip/firewall/filter add chain=input action=accept disabled=no dst-port=53,67,123 in-interface-list=GUEST protocol=udp comment=aw:fw:in:guest-udp
/ip/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=tcp comment=aw:fw:in:guest-tcp
/ip/firewall/filter add chain=input action=accept disabled=no dst-port=13231 in-interface-list=WAN protocol=udp comment=aw:fw:in:wireguard
/ip/firewall/filter add chain=input action=drop disabled=no comment=aw:fw:in:drop
/ipv6/firewall/address-list add address=::/128 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:1
/ipv6/firewall/address-list add address=::1/128 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:2
/ipv6/firewall/address-list add address=fec0::/10 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:3
/ipv6/firewall/address-list add address=::ffff:0.0.0.0/96 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:4
/ipv6/firewall/address-list add address=::/96 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:5
/ipv6/firewall/address-list add address=100::/64 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:6
/ipv6/firewall/address-list add address=2001:db8::/32 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:7
/ipv6/firewall/address-list add address=2001:10::/28 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:8
/ipv6/firewall/address-list add address=3ffe::/16 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:9
/ipv6/firewall/filter add chain=input action=accept connection-state=established,related,untracked disabled=no comment=aw:fw6:in:established
/ipv6/firewall/filter add chain=input action=drop connection-state=invalid disabled=no comment=aw:fw6:in:invalid
/ipv6/firewall/filter add chain=input action=accept disabled=no protocol=icmpv6 comment=aw:fw6:in:icmpv6
/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=33434-33534 protocol=udp comment=aw:fw6:in:traceroute
/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=546 protocol=udp src-address=fe80::/10 comment=aw:fw6:in:dhcpv6
/ipv6/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN comment=aw:fw6:in:lan
/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=udp comment=aw:fw6:in:guest-dns-udp
/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=tcp comment=aw:fw6:in:guest-dns-tcp
/ipv6/firewall/filter add chain=input action=drop disabled=no comment=aw:fw6:in:drop
/ipv6/firewall/filter add chain=forward action=accept connection-state=established,related,untracked disabled=no comment=aw:fw6:fwd:established
/ipv6/firewall/filter add chain=forward action=drop connection-state=invalid disabled=no comment=aw:fw6:fwd:invalid
/ipv6/firewall/filter add chain=forward action=drop disabled=no src-address-list=aw-bad-ipv6 comment=aw:fw6:fwd:bad-src
/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-bad-ipv6 comment=aw:fw6:fwd:bad-dst
/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-port=853 in-interface-list=!WAN log=yes log-prefix=aw-bypass:dot: protocol=tcp comment=aw:fw6:fwd:block-dot
/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-doh-resolvers in-interface-list=!WAN log=yes log-prefix=aw-bypass:doh: comment=aw:fw6:fwd:block-doh
/ipv6/firewall/filter add chain=forward action=drop disabled=no hop-limit=equal:1 protocol=icmpv6 comment=aw:fw6:fwd:bad-hop
/ipv6/firewall/filter add chain=forward action=accept disabled=no protocol=icmpv6 comment=aw:fw6:fwd:icmpv6
/ipv6/firewall/filter add chain=forward action=accept disabled=no dst-port=33434-33534 protocol=udp comment=aw:fw6:fwd:traceroute
/ipv6/firewall/filter add chain=forward action=drop disabled=no in-interface-list=GUEST out-interface-list=!WAN comment=aw:fw6:fwd:guest-isolation
/ipv6/firewall/filter add chain=forward action=drop disabled=no in-interface-list=WAN comment=aw:fw6:fwd:wan-drop
/tool/mac-server set allowed-interface-list=LAN
/tool/mac-server/mac-winbox set allowed-interface-list=LAN
/ip/neighbor/discovery-settings set discover-interface-list=LAN
/ip/dhcp-client remove [find interface=ether1]
/ip/dhcp-client add add-default-route=yes disabled=no interface=ether1 use-peer-dns=no use-peer-ntp=no comment=aw:wan:dhcp-client
/system/identity set name=home-router
/system/clock set time-zone-autodetect=no time-zone-name=Europe/London
/system/ntp/client set enabled=yes servers=162.159.200.123,162.159.200.1,time.cloudflare.com,pool.ntp.org
/certificate add name=aw-rest common-name=home-router days-valid=3650 key-size=2048 key-usage=key-cert-sign,digital-signature,key-encipherment,tls-server
/certificate sign aw-rest
:delay 3s
/certificate import file-name=aw-cacerts.pem passphrase=""
/interface/vlan add name=vlan-guest disabled=no interface=bridge vlan-id=20 comment=aw:net:guest:vlan
/interface/bridge/vlan add bridge=bridge disabled=no tagged=bridge vlan-ids=20 comment=aw:net:guest:bridge-vlan
/interface/list/member add disabled=no interface=vlan-guest list=GUEST comment=aw:net:member:guest:vlan-guest
/ip/address add address=192.168.20.1/24 disabled=no interface=vlan-guest comment=aw:net:guest:address
/ip/pool add name=aw-pool-guest ranges=192.168.20.100-192.168.20.254 comment=aw:net:guest:pool
/ip/dhcp-server add name=aw-dhcp-guest address-lists=aw-net-guest address-pool=aw-pool-guest disabled=no interface=vlan-guest lease-time=4h comment=aw:net:guest:dhcp
/ip/dhcp-server/network add address=192.168.20.0/24 dns-server=192.168.20.1 gateway=192.168.20.1 ntp-server=192.168.20.1 comment=aw:net:guest:dhcp-net
/ipv6/settings set disable-ipv6=no
/ipv6/dhcp-client add add-default-route=yes disabled=no interface=ether1 pool-name=aw-pd request=prefix use-peer-dns=no comment=aw:wan:dhcpv6-client
/ipv6/address add address=::1/64 advertise=yes disabled=no from-pool=aw-pd interface=bridge comment=aw:net:main:address6
/interface/wifi/channel add name=aw-ch-2g band=2ghz-ax disabled=no width=20/40mhz comment=aw:wifi:ch:2g
/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no frequency=5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700 width=20/40/80mhz comment=aw:wifi:ch:5g
/interface/wifi/security add name=aw-sec-home authentication-types=wpa2-psk,wpa3-psk disabled=no ft=yes ft-over-ds=yes passphrase="correct horse battery" wps=disable comment=aw:wifi:sec:home
/interface/wifi/security add name=aw-sec-guest authentication-types=wpa2-psk disabled=no ft=yes ft-over-ds=yes passphrase="welcome-2026" wps=disable comment=aw:wifi:sec:guest
/interface/wifi/datapath add name=aw-dp-home bridge=bridge client-isolation=no disabled=no comment=aw:wifi:dp:home
/interface/wifi/datapath add name=aw-dp-guest bridge=bridge client-isolation=yes disabled=no vlan-id=20 comment=aw:wifi:dp:guest
/interface/wifi/configuration add name=aw-cfg-home-2g channel=aw-ch-2g country="United Kingdom" datapath=aw-dp-home disabled=no hide-ssid=no mode=ap security=aw-sec-home ssid=MyHome comment=aw:wifi:cfg:home:2g
/interface/wifi/configuration add name=aw-cfg-home-5g channel=aw-ch-5g country="United Kingdom" datapath=aw-dp-home disabled=no hide-ssid=no mode=ap security=aw-sec-home ssid=MyHome comment=aw:wifi:cfg:home:5g
/interface/wifi/configuration add name=aw-cfg-guest-2g channel=aw-ch-2g country="United Kingdom" datapath=aw-dp-guest disabled=no hide-ssid=no mode=ap security=aw-sec-guest ssid=MyHome-Guest comment=aw:wifi:cfg:guest:2g
/interface/wifi/configuration add name=aw-cfg-guest-5g channel=aw-ch-5g country="United Kingdom" datapath=aw-dp-guest disabled=no hide-ssid=no mode=ap security=aw-sec-guest ssid=MyHome-Guest comment=aw:wifi:cfg:guest:5g
/interface/wifi set wifi1 configuration=aw-cfg-home-2g disabled=no comment=aw:wifi:radio:2g
/interface/wifi set wifi2 configuration=aw-cfg-home-5g disabled=no comment=aw:wifi:radio:5g
/interface/wifi add name=wifi1-guest configuration=aw-cfg-guest-2g disabled=no master-interface=wifi1 comment=aw:wifi:if:guest:2g
/interface/wifi add name=wifi2-guest configuration=aw-cfg-guest-5g disabled=no master-interface=wifi2 comment=aw:wifi:if:guest:5g
/ip/dns/forwarders add name=aw-upstream disabled=no dns-servers=9.9.9.9,149.112.112.112 doh-servers=https://dns.quad9.net/dns-query verify-doh-cert=yes comment=aw:dns:forwarder:upstream
/ip/dns set address-list-extra-time=1d allow-remote-requests=yes cache-size=24576 mdns-repeat-ifaces="" servers=9.9.9.9,149.112.112.112 use-doh-server=https://dns.quad9.net/dns-query verify-doh-cert=yes
/ip/dns/adlist add disabled=no ssl-verify=yes url=https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/pro.txt comment=aw:dns:adlist:hagezi-pro
/ip/dns/static add name=nas.home address=192.168.88.10 disabled=no comment=aw:dns:local:nas.home
/ip/dns/static add name=www.google.com cname=forcesafesearch.google.com disabled=no type=CNAME comment=aw:dns:safesearch:google
/ip/dns/static add name=www.youtube.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-1
/ip/dns/static add name=m.youtube.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-2
/ip/dns/static add name=youtubei.googleapis.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-3
/ip/dns/static add name=youtube.googleapis.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-4
/ip/dns/static add name=www.youtube-nocookie.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-5
/ip/dns/static add name=www.bing.com cname=strict.bing.com disabled=no type=CNAME comment=aw:dns:safesearch:bing
/ip/dns/static add name=duckduckgo.com cname=safe.duckduckgo.com disabled=no type=CNAME comment=aw:dns:safesearch:ddg
/ip/dns/static add name=mask.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask.icloud.com
/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com
/ip/dns/static add name=example.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:block:example.com
/ip/dns/static add name=needed.example.net disabled=no forward-to=aw-upstream match-subdomain=no type=FWD comment=aw:dns:allow:needed.example.net
/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-dev-kids-ipad comment=aw:dev:kids-ipad:member
/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-grp-kids comment=aw:dev:kids-ipad:group
/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-dev-old-tv comment=aw:dev:old-tv:member
/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:feodo:in: src-address-list=aw-threat-feodo comment=aw:fw:raw:threat-src:feodo
/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-feodo in-interface-list=!WAN log=yes log-prefix=aw-threat:feodo:out: comment=aw:fw:raw:threat-dst:feodo
/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:spamhaus-drop:in: src-address-list=aw-threat-spamhaus-drop comment=aw:fw:raw:threat-src:spamhaus-drop
/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-spamhaus-drop in-interface-list=!WAN log=yes log-prefix=aw-threat:spamhaus-drop:out: comment=aw:fw:raw:threat-dst:spamhaus-drop
/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:dshield:in: src-address-list=aw-threat-dshield comment=aw:fw:raw:threat-src:dshield
/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-dshield in-interface-list=!WAN log=yes log-prefix=aw-threat:dshield:out: comment=aw:fw:raw:threat-dst:dshield
/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:firehol-level1:in: src-address-list=aw-threat-firehol-level1 comment=aw:fw:raw:threat-src:firehol-level1
/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-firehol-level1 in-interface-list=!WAN log=yes log-prefix=aw-threat:firehol-level1:out: comment=aw:fw:raw:threat-dst:firehol-level1
/ip/firewall/filter add chain=forward action=reject disabled=no reject-with=icmp-network-unreachable src-mac-address=AA:BB:CC:DD:EE:01 comment=aw:pause:old-tv
/ip/firewall/filter add chain=forward action=fasttrack-connection connection-mark=no-mark connection-state=established,related disabled=no comment=aw:fw:fwd:fasttrack
/ip/firewall/filter add chain=forward action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:fwd:established
/ip/firewall/filter add chain=forward action=drop connection-state=invalid disabled=no comment=aw:fw:fwd:invalid
/ip/firewall/filter add chain=forward action=drop connection-nat-state=!dstnat disabled=no in-interface-list=WAN comment=aw:fw:fwd:wan-nodstnat
/ip/firewall/filter add chain=forward action=add-src-to-address-list address-list=aw-portscan address-list-timeout=1d disabled=no in-interface-list=!WAN log=yes log-prefix=aw-portscan: protocol=tcp psd=21,3s,3,1 comment=aw:fw:fwd:psd
/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=853 in-interface-list=!WAN log=yes log-prefix=aw-bypass:dot: protocol=tcp comment=aw:fw:fwd:block-dot
/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-doh-resolvers in-interface-list=!WAN log=yes log-prefix=aw-bypass:doh: comment=aw:fw:fwd:block-doh
/ip/dns/static add name=tiktok.com address-list=aw-dom-no-tiktok-kids disabled=no forward-to=aw-upstream match-subdomain=yes type=FWD comment=aw:rule:no-tiktok-kids:dns
/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-dom-no-tiktok-kids src-address-list=aw-grp-kids comment=aw:rule:no-tiktok-kids
/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=23 in-interface-list=!WAN protocol=tcp time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:no-telnet
/ip/firewall/filter add chain=forward action=drop disabled=no in-interface-list=GUEST out-interface-list=!WAN comment=aw:fw:fwd:guest-isolation
/ip/firewall/nat add chain=srcnat action=masquerade disabled=no ipsec-policy=out,none out-interface-list=WAN comment=aw:fw:nat:masquerade
/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=udp to-ports=53 comment=aw:fw:nat:dns-udp
/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=tcp to-ports=53 comment=aw:fw:nat:dns-tcp
/ip/kid-control add name=aw-kc-kids-ipad mon=7h-20h tue=7h-20h wed=7h-20h thu=7h-20h fri=7h-20h sat=8h-21h sun=8h-21h disabled=no
/ip/kid-control/device add name=kids-ipad disabled=no mac-address=AA:BB:CC:DD:EE:FF user=aw-kc-kids-ipad
/interface/wireguard add name=wireguard1 disabled=no listen-port=13231 private-key="dGVzdC1vbmx5LTMyLWJ5dGUtcGxhY2Vob2xkZXIteHg=" comment=aw:vpn:wg
/interface/list/member add disabled=no interface=wireguard1 list=VPN comment=aw:net:member:vpn:wireguard1
/ip/address add address=10.44.0.1/24 disabled=no interface=wireguard1 comment=aw:vpn:address
/ip/firewall/address-list add address=10.44.0.0/24 disabled=no list=aw-vpn-clients comment=aw:vpn:clients
/interface/wireguard/peers add name=ajay-phone allowed-address=10.44.0.2/32 disabled=no interface=wireguard1 public-key="pPeerPublicKeyBase64ForTestsOnly00000000000=" comment=aw:vpn:peer:ajay-phone
/ip/cloud set ddns-enabled=yes update-time=no
/interface/bridge set bridge vlan-filtering=yes
/ip/service set telnet disabled=yes
/ip/service set ftp disabled=yes
/ip/service set www disabled=yes
/ip/service set api disabled=yes
/ip/service set api-ssl disabled=yes
/ip/service set reverse-proxy disabled=yes
/ip/service set ssh available-from=192.168.88.0/24 disabled=no
/ip/service set winbox available-from=192.168.88.0/24 disabled=no
/ip/service set www-ssl available-from=192.168.88.0/24 certificate=aw-rest disabled=no
/ip/ssh set strong-crypto=yes
/tool/bandwidth-server set enabled=no
/ip/upnp set enabled=no
/system/logging/action add name=awremote remote=192.168.88.10 remote-log-format=syslog remote-port=514 src-address=192.168.88.1 syslog-facility=daemon target=remote
/system/logging add action=awremote topics=firewall
/system/logging add action=awremote topics=dhcp
/system/logging add action=awremote topics=wireless
/system/logging add action=awremote topics=system
/system/logging add action=awremote topics=account
/system/logging add action=awremote topics=critical
/system/logging add action=awremote topics=error
/system/logging add action=awremote topics=warning
/system/logging add action=awremote topics=dns,!packet
/user set admin disabled=yes
