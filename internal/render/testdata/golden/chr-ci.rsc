# amberwall take-over script
# board: CHR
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
/ip/address add address=192.168.88.1/24 disabled=no interface=bridge comment=aw:net:main:address
/ip/pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.200 comment=aw:net:main:pool
/ip/dhcp-server add name=aw-dhcp-main address-lists=aw-net-main address-pool=aw-pool-main disabled=no interface=bridge lease-time=1d comment=aw:net:main:dhcp
/ip/dhcp-server/network add address=192.168.88.0/24 dns-server=192.168.88.1 gateway=192.168.88.1 ntp-server=192.168.88.1 comment=aw:net:main:dhcp-net
/ip/dhcp-server/lease add address=192.168.88.50 address-lists="" disabled=no mac-address=AA:BB:CC:00:00:01 server=aw-dhcp-main comment=aw:dev:rig-tablet:lease
/ip/dhcp-server/lease add address=192.168.88.51 address-lists="" disabled=no mac-address=AA:BB:CC:00:00:02 server=aw-dhcp-main comment=aw:dev:rig-laptop:lease
/ip/firewall/address-list add address=192.168.88.10 disabled=no list=aw-mgmt comment=aw:fw:mgmt:host
/ip/firewall/address-list add address=10.0.2.0/24 disabled=no list=aw-mgmt comment=aw:fw:mgmt:source:10.0.2.0/24
/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN src-address-list=aw-mgmt comment=aw:fw:in:mgmt
/ip/firewall/filter add chain=input action=accept disabled=no dst-port=22,443 in-interface-list=WAN protocol=tcp src-address-list=aw-mgmt comment=aw:fw:in:mgmt-wan
/ip/firewall/filter add chain=input action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:in:established
/ip/firewall/filter add chain=input action=drop connection-state=invalid disabled=no comment=aw:fw:in:invalid
/ip/firewall/filter add chain=input action=accept disabled=no protocol=icmp comment=aw:fw:in:icmp
/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN comment=aw:fw:in:lan
/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=VPN comment=aw:fw:in:vpn
/ip/firewall/filter add chain=input action=accept disabled=no dst-port=13231 in-interface-list=WAN protocol=udp comment=aw:fw:in:wireguard
/ip/firewall/filter add chain=input action=drop disabled=no comment=aw:fw:in:drop
/ipv6/settings set disable-ipv6=yes
/tool/mac-server set allowed-interface-list=LAN
/tool/mac-server/mac-winbox set allowed-interface-list=LAN
/ip/neighbor/discovery-settings set discover-interface-list=LAN
/ip/dhcp-client remove [find interface=ether1]
/ip/dhcp-client add add-default-route=yes disabled=no interface=ether1 use-peer-dns=no use-peer-ntp=no comment=aw:wan:dhcp-client
/system/identity set name=aw-chr
/system/clock set time-zone-autodetect=no time-zone-name=Europe/London
/system/ntp/client set enabled=yes servers=162.159.200.123,162.159.200.1,time.cloudflare.com,pool.ntp.org
/certificate add name=aw-rest common-name=aw-chr days-valid=3650 key-size=2048 key-usage=key-cert-sign,digital-signature,key-encipherment,tls-server
/certificate sign aw-rest
:delay 3s
/certificate import file-name=aw-cacerts.pem passphrase=""
/ip/dns/forwarders add name=aw-upstream disabled=no dns-servers=10.0.2.3 doh-servers="" verify-doh-cert=no comment=aw:dns:forwarder:upstream
/ip/dns set address-list-extra-time=1d allow-remote-requests=yes cache-size=24576 mdns-repeat-ifaces="" servers=10.0.2.3 use-doh-server="" verify-doh-cert=no
/ip/dns/static add name=mask.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask.icloud.com
/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com
/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-dev-rig-tablet comment=aw:dev:rig-tablet:member
/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-grp-kids comment=aw:dev:rig-tablet:group
/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-dev-rig-laptop comment=aw:dev:rig-laptop:member
/ip/firewall/filter add chain=forward action=reject disabled=no reject-with=icmp-network-unreachable src-mac-address=AA:BB:CC:00:00:01 comment=aw:pause:rig-tablet
/ip/firewall/filter add chain=forward action=fasttrack-connection connection-mark=no-mark connection-state=established,related disabled=no comment=aw:fw:fwd:fasttrack
/ip/firewall/filter add chain=forward action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:fwd:established
/ip/firewall/filter add chain=forward action=drop connection-state=invalid disabled=no comment=aw:fw:fwd:invalid
/ip/firewall/filter add chain=forward action=drop connection-nat-state=!dstnat disabled=no in-interface-list=WAN comment=aw:fw:fwd:wan-nodstnat
/ip/dns/static add name=kids-video.example address-list=aw-dom-no-video-kids disabled=no forward-to=aw-upstream match-subdomain=yes type=FWD comment=aw:rule:no-video-kids:dns
/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-dom-no-video-kids src-address-list=aw-grp-kids comment=aw:rule:no-video-kids
/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=23 in-interface-list=!WAN protocol=tcp time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:no-telnet
/ip/firewall/filter add chain=forward action=drop disabled=no dst-address=198.51.100.0/24 src-address-list=aw-dev-rig-laptop comment=aw:rule:no-doc-range
/ip/firewall/nat add chain=srcnat action=masquerade disabled=no ipsec-policy=out,none out-interface-list=WAN comment=aw:fw:nat:masquerade
/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=udp to-ports=53 comment=aw:fw:nat:dns-udp
/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=tcp to-ports=53 comment=aw:fw:nat:dns-tcp
/ip/kid-control add name=aw-kc-rig-laptop mon=7h-20h tue=7h-20h wed=7h-20h thu=7h-20h fri=7h-20h sat=8h-21h sun=8h-21h disabled=no
/ip/kid-control/device add name=rig-laptop disabled=no mac-address=AA:BB:CC:00:00:02 user=aw-kc-rig-laptop
/interface/wireguard add name=wireguard1 disabled=no listen-port=13231 private-key="QFX5kGKUZ4Xf1S2mYHVfKMAcXvYGCLkYNgH6nRq9dXk=" comment=aw:vpn:wg
/interface/list/member add disabled=no interface=wireguard1 list=VPN comment=aw:net:member:vpn:wireguard1
/ip/address add address=10.44.0.1/24 disabled=no interface=wireguard1 comment=aw:vpn:address
/ip/firewall/address-list add address=10.44.0.0/24 disabled=no list=aw-vpn-clients comment=aw:vpn:clients
/interface/wireguard/peers add name=rig-phone allowed-address=10.44.0.2/32 disabled=no interface=wireguard1 public-key="mVYS8kmYzPbKHYm0lJDdyMnhbVJdWCsw7KQHQFvQqGM=" comment=aw:vpn:peer:rig-phone
/interface/wireguard/peers add name=rig-laptop allowed-address=10.44.0.3/32 disabled=no interface=wireguard1 public-key="xTIBA8dKBGmBnpROvGVKpcVmAmWpZdqLBQxLAJ5RGXs=" comment=aw:vpn:peer:rig-laptop
/ip/firewall/filter add chain=forward action=drop disabled=no in-interface-list=VPN out-interface-list=!WAN src-address=10.44.0.3 comment=aw:vpn:peer:rig-laptop:no-lan
/ip/cloud set ddns-enabled=auto update-time=no
/interface/bridge set bridge vlan-filtering=yes
/ip/service set telnet disabled=yes
/ip/service set ftp disabled=yes
/ip/service set www disabled=yes
/ip/service set api disabled=yes
/ip/service set api-ssl disabled=yes
/ip/service set reverse-proxy disabled=yes
/ip/service set ssh available-from=192.168.88.0/24,10.0.2.0/24 disabled=no
/ip/service set winbox available-from=192.168.88.0/24,10.0.2.0/24 disabled=no
/ip/service set www-ssl available-from=192.168.88.0/24,10.0.2.0/24 certificate=aw-rest disabled=no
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
