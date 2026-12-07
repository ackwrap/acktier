part of 'l10n.dart';

const _zhExit = {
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
};
