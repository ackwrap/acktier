import 'package:flutter/widgets.dart';

import 'services/center.dart';

part 'l10n_zh.dart';
part 'l10n_zh_exit.dart';
part 'l10n_zh_p2p.dart';
part 'l10n_zh_tenant.dart';
part 'l10n_zh_updates.dart';

String tr(BuildContext context, String text) =>
    Localizations.localeOf(context).languageCode == 'zh'
    ? (_zh[text] ?? _zhExit[text] ?? _zhP2p[text] ?? _zhTenant[text] ?? _zhUpdates[text] ?? text)
    : text;

String describeFailure(BuildContext context, Object error) {
  if (error is AppFailure) {
    final message = _errors[error.code];
    if (message != null) return tr(context, message);
    return error.detail ?? tr(context, _errors['unknown']!);
  }
  return tr(context, _errors['unknown']!);
}

const _errors = {
  'bad_password': 'The administrator password is incorrect.',
  'bad_credentials': 'The username or password is incorrect.',
  'forbidden': 'You do not have permission to perform this action.',
  'tenant_not_found': 'The requested tenant could not be found.',
  'tenant_suspended': 'This tenant is currently suspended.',
  'tenant_quota_exceeded': 'This tenant has reached its configured quota.',
  'unauthenticated': 'Your session expired. Sign in again.',
  'invalid_address': 'Enter an HTTPS URL. HTTP is allowed only on loopback.',
  'insecure_http_disabled':
      'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
  'invalid_response': 'The server did not return a valid API response.',
  'redirect': 'The server redirected the request. Check the address.',
  'timeout': 'The operation timed out. Refresh before retrying a write.',
  'draft_changed': 'The draft changed. Reload and review it before continuing.',
  'bad_revision': 'The draft changed. Reload and review it before continuing.',
  'invalid_pairing_code':
      'Enter the 32-character pairing code from the center.',
  'trusted_signing_directory_absolute': 'Enter an absolute directory path.',
  'trusted_identity_unavailable': 'Could not read the local signing identity.',
  'trusted_local_profile_in_use':
      'The current daemon profile is in use or belongs to a different network.',
  'trusted_join_trust_unavailable':
      'Could not read the public trust file for this signing device.',
  'daemon_unreachable': 'Cannot reach the local acktierd daemon. Start it or check the LocalAPI address.',
  'daemon_binary_missing': 'Cannot find acktierd executable. Build bin/acktierd or set its path in Config.',
  'local_unauthorized': 'Local daemon token mismatch or permission denied. Restart acktierd under this user.',
  'daemon_local_only': 'Daemon control requires a local connection.',
  'daemon_ipc_unverified': 'Could not verify that acktierd owns the Windows named pipe. Local data is unavailable.',
  'daemon_service_unmatched':
      'Could not match this daemon to the installed system service.',
  'daemon_service_auto_endpoint_required':
      'Set the LocalAPI endpoint to auto in Config before installing the system service.',
  'daemon_service_status_unknown':
      'Could not check whether the system service is installed.',
  'daemon_service_profile_mismatch':
      'The running daemon does not use the saved desktop enrollment.',
  'daemon_service_recovery_failed':
      'Installation failed and the desktop daemon could not be restarted.',
  'daemon_exit_routes_inactive':
      'System traffic is not using the selected exit.',
  'daemon_shutdown_unsupported': 'The running acktierd does not support shutdown from the app. Stop the old process and start the bundled acktierd.',
  'daemon_restart_unsupported':
      'This daemon does not support restart. Update acktierd.',
  'daemon_start_timeout': 'Timed out waiting for acktierd to start responding.',
  'daemon_join_required': 'Join a center before starting acktierd.',
  'daemon_enrollment_unverified':
      'The center did not confirm enrollment for this node.',
  'daemon_enrollment_pending': 'Waiting for owner approval. Retry joining after the owner approves this node.',
  'daemon_enrollment_trust_missing': 'Get a new center-managed enrollment code, or import the trust file from your administrator.',
  'enrollment_trust_busy': 'Wait for the trust file import to finish.',
  'enrollment_trust_read_failed':
      'Could not read the saved trust file. Import it again.',
  'enrollment_trust_import_failed':
      'Could not import trust.json. Check that it is a public trust file.',
  'enrollment_trust_remove_failed': 'Could not remove the saved trust file.',
  'vpn_enrollment_required':
      'Get enrollment approved before connecting the VPN.',
  'vpn_enrollment_busy': 'Finish the current action or disconnect the VPN before changing enrollment.',
  'vpn_permission_denied': 'VPN permission was denied or revoked.',
  'vpn_core_unavailable':
      'This installation does not contain a compatible AckTier core.',
  'vpn_app_group_unavailable': 'The app and VPN extension cannot share their node profile. Check App Groups signing.',
  'vpn_start_timeout': 'Timed out waiting for an authorized VPN configuration.',
  'daemon_stop_timeout': 'Timed out waiting for acktierd to stop.',
  'daemon_restart_timeout':
      'Timed out waiting for the restarted acktierd to respond.',
  'service_elevation_failed':
      'Administrator authorization was denied or the service command failed.',
  'service_authorization_cancelled':
      'Administrator authorization was cancelled.',
  'service_authorization_unavailable': 'Could not get administrator authorization. Open AckTier from the desktop app menu and try again.',
  'service_control_failed':
      'The system service command failed. See Logs for details.',
  'unknown': 'Connection or operation failed. Check the address and service.',
};
