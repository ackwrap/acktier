part of 'l10n.dart';

const _zhExit = {
  'One-way isolate node': '单向隔离节点',
  'Rules are evaluated from top to bottom. Use the wizard to isolate a node or allow full mesh.':
      '规则从上到下依次匹配。可使用向导隔离节点或放行全网互联。',
  'All members and hosts': '全部成员和主机',
  'Isolated node': '要隔离的节点',
  'Allow all ports between overlay addresses. Subnet routes need separate rules.':
      '允许虚拟网络地址之间的所有端口。子网路由需要单独设置规则。',
  'Edit member tags and advertised subnets in this draft.':
      '在草稿中编辑成员标签和通告的子网。',
  'Use a member or subnet.': '请选择成员或填写子网。',
  'Choose another alias.': '请使用其他别名。',
  'Policy preview (read-only)': '策略预览（只读）',
  'Install the system service to enable virtual LAN access and subnet routes in place of memory TUN mode.':
      '当前使用内存 TUN 模式。请安装系统服务以启用虚拟内网访问和子网路由。',
  'AckTier needs one-time administrator authorization to install the system service and create the virtual adapter for virtual LAN access and subnet routes.':
      'AckTier 需要一次管理员授权来安装系统服务并创建虚拟网卡，以启用虚拟内网访问和子网路由。',
  'Internet exit': '上网出口',
  'Follow exit default': '跟随节点默认策略',
  'Exit host direct': '出口节点本机直出',
  'Auto group': '自动选优组',
  'Custom SOCKS5': '自定义 SOCKS5',
  'Selected exit unavailable': '所选出口不可用',
  'Exit catalogue unavailable': '暂时无法读取出口列表',
  'Exit selection was not confirmed': '出口未确认本次选择',
  'Publish Internet exits': '发布可选上网出口',
  'Allow clients to choose': '允许客户端选择上网出口',
  'Allow host direct': '允许出口节点本机直出',
  'Custom proxies (JSON)': '自定义 SOCKS5（JSON）',
  'Exit protection saved; system exit routes are inactive.': '出口保护已保存；系统出口路由尚未生效。',
  'Exit protection update could not be confirmed.': '无法确认出口保护的更新结果。',
  'Strict protection requires active system exit routes.': '严格保护需要已生效的系统出口路由。',
  'Configuration imported. Exit protection was not changed; select it in Overview.': '配置已导入。出口保护未更改，请在概览中选择档位。',
  'Exit protection': '出口保护',
  'Off': '关闭',
  'No extra bypass blocking or disconnect protection; keeps the selected exit node.':
      '不启用额外的防绕过或断线保护，不取消已选择的出口节点。',
  'Block bypass while connected': '仅运行时防绕过',
  'Blocks public Internet bypass while the exit tunnel is active, without disconnect blocking.':
      '出口隧道运行时阻止公网流量绕过隧道，不启用断线阻断。',
  'Block bypass and block direct fallback': '防绕过并在断线时阻断直连',
  'Includes runtime bypass blocking; keeps blocking direct fallback if the exit fails.':
      '包含运行时防绕过；出口失效时仍阻止回退到本地公网。',
  'Select a global exit node first': '请先选择全局出口节点',
  'The global exit node changed while confirming; exit protection was not enabled.':
      '确认期间全局出口节点已变更，未启用断线阻断。',
  'Exit protection updated': '出口保护已更新',
  'Enable "Block bypass and block direct fallback"?':
      '确认开启「防绕过并在断线时阻断直连」？',
  'Current global exit node': '当前全局出口节点',
  'Block fallback to local broadband': '严格防回退，绝不切回本地宽带',
  'Includes runtime bypass blocking. If the exit node goes offline, an intermediate relay hop fails, the control stream drops, or acktierd restarts/crashes, the OS-level kill-switch will keep dropping direct public Internet traffic instead of falling back to local broadband.':
      '包含运行时防绕过。开启后，一旦所选出口节点宕机、中间中继节点断开、控制面失联，甚至 acktierd 重启或异常退出，系统级防泄漏规则仍会持续阻断所有公网直连流量，宁愿断网也不会回退到本地宽带出口。',
  'What remains reachable': '仍保持放行的通信',
  'Loopback (localhost) and AckTier encrypted underlay':
      '本地回环（localhost）与 AckTier 加密底层通信',
  'Local LAN: Allowed': '本地局域网：已放行',
  'Local LAN: Blocked': '本地局域网：未放行（已阻断）',
  'Direct bypass (IP/CIDR)': '直连例外（IP/CIDR）',
  'Direct bypass (IP/CIDR): None configured': '直连例外（IP/CIDR）：未配置',
  'How to disarm protection': '如何解除保护',
  'Switch "Exit protection" to "Off" or "Block bypass while connected", or switch "Global exit node" back to Direct local broadband at any time. Protection disarms immediately without restarting.':
      '随时将「出口保护」切回「关闭」或「仅运行时防绕过」，或将「全局出口节点」切回「直连 / 关闭」，系统会自动解除阻断并立即恢复直连，无需重启。',
  'Confirm enable': '确认开启',
  'Exit upstream proxy': '出口上游代理',
  'Outbound TCP, UDP, and exit DNS use the upstream SOCKS5 / sub2proxy proxy pool while ICMP stays on this machine\'s NIC.':
      '出站 TCP、UDP 与出口 DNS 将经由上游 SOCKS5 / sub2proxy 代理池转发，ICMP 保持通过本机网卡直出。',
  'proxy': '个代理',
  'proxies': '个代理',
  'Sticky random': '固定随机',
  'Per-connection random': '按连接逐流随机',
  'Active proxy': '当前代理',
  'Active node': '当前节点',
  'Proxy pool': '代理池',
  'Node group': '节点分组',
  'Exit IP (feed-reported)': '出口 IP（订阅上报）',
  'Assigned per connection; no fixed IP': '按连接分配，无固定 IP',
  'Waiting for a proxy': '等待可用代理',
  'Last refresh': '上次刷新',
  'sub2proxy Feed API URL': 'sub2proxy 接口地址',
  'http://127.0.0.1:38470 or auto': 'http://127.0.0.1:38470 或 auto',
  'Enable HTTP Feed API in sub2proxy Settings, or enter "auto" for local discovery.':
      '请在 sub2proxy 设置中启用 HTTP Feed API，或填写 auto 自动探测本地端口。',
  'Pool selection mode': '代理池策略',
  'Sticky random (rotate on demand)': '固定随机（支持一键换 IP）',
  'SOCKS5 proxy URL(s)': 'SOCKS5 代理地址',
  'Optional comma- or newline-separated socks5://[user:pass@]host:port entries.':
      '可选，支持逗号或换行分隔多个 socks5://[user:pass@]host:port 地址。',
  'Upstream DNS servers': '上游 DNS 服务器',
  'Optional DNS servers queried through the upstream proxy.':
      '可选，通过上游代理池解析出口 DNS 的服务器列表。',
  'Apply upstream': '保存并生效',
  'Random switch': '随机切换节点',
  'Clear upstream': '清除上游代理',
  'Exit upstream proxy updated': '出口上游代理已更新',
  'Exit upstream proxy cleared': '已清除出口上游代理',
  'Switched to a new upstream proxy': '已随机切换上游代理节点',
  'This device is now an exit node': '本机已被设为出口节点',
  'Previous global exit node': '原全局出口节点',
  'External exit node automatically cleared': '已自动取消外部全局出口',
  'The Control Center approved this device as an exit node (0.0.0.0/0 / ::/0). To avoid routing conflicts, loops, or blocking local sub2proxy and exit traffic, AckTier automatically switched this device back to direct broadband and disarmed disconnect blocking.':
      '控制中心已批准本机作为出口节点（0.0.0.0/0 / ::/0）。为避免路由冲突、回环或阻断本地 sub2proxy 与出口转发流量，AckTier 已自动将本机切回本地宽带直连，并解除断线阻断保护。',
  'How to use another exit node later': '如需改用其他出口节点',
  'Revoke this device\'s default-route (0.0.0.0/0 / ::/0) approval in the Control Center first, then select another global exit node here.':
      '请先在控制中心撤销本机的默认路由（0.0.0.0/0 / ::/0）批准，然后再在此处选择其他全局出口节点。',
  'Cannot use another global exit node': '无法同时使用其他出口节点',
  'Blocked target exit node': '已拦截的目标出口',
  'Exit node mutual exclusion': '出口节点互斥保护',
  'This device is currently approved as an exit node (0.0.0.0/0 / ::/0) and cannot simultaneously route its own traffic through another global exit node.':
      '本机当前已获批作为出口节点（0.0.0.0/0 / ::/0），不能同时将自身流量转发到其他全局出口节点。',
  'How to switch to another exit node': '如何切换为使用其他出口',
  'Disable this device\'s exit-node route (0.0.0.0/0 / ::/0) approval in the Control Center first, then choose another global exit node.':
      '请先在控制中心关闭本机的出口节点路由（0.0.0.0/0 / ::/0）批准，然后再选择其他全局出口节点。',
  'Got it': '知道了',
  'The exit selection was cleared. Removal of the previous system routes is not yet confirmed.':
      '已清除出口选择，尚未确认系统已撤销原出口路由。',
  'This device is approved as an exit node and cannot use another global exit node.':
      '本机当前已获批作为出口节点，不能同时选择其他全局出口节点。',
  'Details': '查看说明',
  'Unavailable while this device is an exit node': '本机作为出口节点时不可启用',
  'Direct bypass': '直连例外',
  'IP / CIDR exceptions': 'IP / CIDR 直连例外',
  'Enter IP/CIDR here. For domains, expand "Direct rules" below.':
      '此处仅支持 IP / CIDR；域名规则请展开下方「直连规则」添加。',
  'Direct rules': '直连规则',
  'Click to configure': '点击展开配置',
  'Custom DNS': '自定义 DNS',
  'Add direct domain or suffix': '添加直连域名或后缀规则',
  'Invalid domain rule': '域名规则格式无效',
  'Enter domains here. Add IP/CIDR in the box above.':
      '此处用于添加域名规则，IP / CIDR 请在上方输入框添加。',
  'No custom domain rules added': '暂未添加自定义域名规则',
  'Custom direct DNS (blank uses physical NIC DNS)':
      '自定义直连 DNS（留空默认用物理网卡 DNS）',
  'Invalid direct DNS server': '直连 DNS 地址格式无效',
  'Matched domains resolve via physical NIC / direct DNS and bypass the exit tunnel.':
      '命中域名走本地物理网卡 / 直连 DNS 解析，流量直出不经过出口隧道。',
  'Direct bypass (domains)': '直连例外（域名）',
};
