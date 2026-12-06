part of 'l10n.dart';

const _zhExit = {
  'Block fallback to direct Internet': '禁止回退直连',
  'Available only when a global exit node is selected':
      '仅在选择全局出口节点后可用',
  'Drop direct public traffic if the exit node or relay fails':
      '出口或中继故障时阻断公网直连，避免回退到本地宽带',
  'Active: drops direct public traffic on exit failure':
      '已启用：出口异常、中继中断或守护重启时将阻断公网直连',
  'Enable "Block fallback to direct Internet"?': '确认开启「禁止回退直连」？',
  'Current global exit node': '当前全局出口节点',
  'Block fallback to local broadband': '严格防回退，绝不切回本地宽带',
  'When enabled, if the exit node goes offline, an intermediate relay hop fails, the control stream drops, or acktierd restarts/crashes, the OS-level kill-switch will keep dropping all direct public Internet traffic instead of falling back to local broadband.':
      '开启后，一旦所选出口节点宕机、中间中继节点断开、控制面失联，甚至 acktierd 重启或异常退出，系统级防泄漏规则仍会持续阻断所有公网直连流量，宁愿断网也不会回退到本地宽带出口。',
  'What remains reachable': '仍保持放行的通信',
  'Loopback (localhost), allowed local LAN (such as SSH or router management), your explicit Direct Bypass IP/CIDR list, and AckTier encrypted underlay traffic stay reachable.':
      '本地回环（localhost）、已放行的本地局域网（如 SSH/内网管理）、你手动配置的「直连例外（IP/CIDR）」列表，以及 AckTier 自身加密隧道底层通信仍保持放行。',
  'How to restore direct Internet': '如何随时恢复直连',
  'Disable this switch or switch the Global Exit Node back to Direct local broadband at any time. The kill-switch disarms immediately without restarting.':
      '随时关闭本开关，或在总览页将「全局出口节点」切回「直出本地宽带」，系统会自动解除阻断并立即恢复直连，无需重启。',
  'Confirm enable': '确认开启',
  'Block fallback to direct Internet enabled': '已开启禁止回退直连',
  'Block fallback to direct Internet disabled': '已关闭禁止回退直连',
};
