import { messages } from './i18n.js';

Object.assign(messages.zh, {
  deleteEnrollmentDescription: '断开组网并删除此路由器保存的中心地址、节点身份、入网凭据，以及 LuCI 管理的可信签发密钥、配对记录和策略。传输设置和中心数据库保留。删除签发密钥后，这台路由器不能再为原中心签发策略。',
  deleteEnrollmentDone: '已清除本机组网配置和可信节点状态。',
  tnPairStarting: '配对成功，路由器正在启动组网。',
  tnPairStartupNotQueued: '配对成功，但无法保存待入网状态。请查看系统日志。',
});

Object.assign(messages.en, {
  deleteEnrollmentDescription: 'Disconnect and delete this router’s saved center address, node identity, enrollment credentials, and LuCI-managed trusted signer key, pairing, and policy. Listener settings and the center database are kept. This router can no longer sign policy for the original center.',
  deleteEnrollmentDone: 'Local enrollment and trusted node state cleared.',
  tnPairStarting: 'Paired. The router is starting the VPN.',
  tnPairStartupNotQueued: 'Paired, but the pending local enrollment could not be saved. Check the system log.',
});
