part of 'l10n.dart';

const _zhTenant = {
  // Multi-tenant center login
  'Username (optional)': '用户名（可选）',
  'Username (optional for default admin)': '用户名（留空使用默认管理员 admin）',
  'Sign in with your center administrator credentials.':
      '使用中心管理员凭据登录。',
  'Leave username blank for single-tenant centers or the default admin account.':
      '单租户中心或默认 admin 账号可直接留空用户名，仅输入密码登录。',

  // Roles & storage
  'Super Admin': '超级管理员',
  'Tenant Admin': '租户管理员',
  'Multi-tenant': '多租户',
  'Single-tenant': '单租户',
  'Storage driver': '存储引擎',

  // Tenant selector & summary
  'Active tenant': '当前租户',
  'Tenant': '租户',
  'Tenants': '租户列表',
  'Switch tenant': '切换租户',
  'No tenants available': '暂无可用租户',
  'Suspended': '已停用',
  'Active': '运行中',
  'Node quota': '节点配额',
  'Relay limit': '中继限速',
  'Unlimited': '无限制',
  'Nodes': '节点',
  'Enrollment keys': '接入密钥',
  'No nodes in this tenant': '该租户下暂无节点',
  'No enrollment keys in this tenant': '该租户下暂无接入密钥',
  'Setup required': '等待初始化',
  'Managed': '中心托管',
  'Trusted-node observer': '可信节点只读',

  // Create tenant dialog
  'Create tenant': '新建租户',
  'Create a new isolated tenant workspace on this center.':
      '在此中心上创建一个全新的独立租户工作空间。',
  'Tenant slug': '租户标识 (Slug)',
  'e.g. acme': '例如 acme',
  'Tenant name': '租户名称',
  'e.g. Acme Corp': '例如 Acme 团队',
  'Max nodes (0 = unlimited)': '最大节点数（0 表示不限）',
  'Max relay Mbps (0 = unlimited)': '最大中继带宽 Mbps（0 表示不限）',
  'Enter a valid tenant slug (lowercase letters, digits, hyphens).':
      '请输入有效的租户标识（小写字母、数字、连字符）。',
  'Tenant created': '租户已创建',
  'Switched active tenant': '已切换当前租户',

  // Multi-tenant API errors
  'The username or password is incorrect.': '用户名或密码不正确。',
  'You do not have permission to perform this action.': '当前账号没有执行该操作的权限。',
  'The requested tenant could not be found.': '找不到指定的租户。',
  'This tenant is currently suspended.': '该租户当前已被停用。',
  'This tenant has reached its configured quota.': '该租户已达到配置的配额上限。',
};
