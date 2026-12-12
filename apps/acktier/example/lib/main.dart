import 'package:acktier_app/acktier.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import 'desktop_pages.dart';

void main() => runApp(
  EmbeddedHostApp(
    mobile: switch (defaultTargetPlatform) {
      TargetPlatform.android || TargetPlatform.iOS => true,
      _ => false,
    },
  ),
);

class EmbeddedHostApp extends StatefulWidget {
  const EmbeddedHostApp({super.key, required this.mobile});

  final bool mobile;

  @override
  State<EmbeddedHostApp> createState() => _EmbeddedHostAppState();
}

class _EmbeddedHostAppState extends State<EmbeddedHostApp> {
  final _mobile = _DemoMobile();
  var _locale = const Locale('en');

  Widget _configuration(BuildContext context, Json? status) => Center(
    child: Text('Host settings · ${status?['ipv4'] ?? 'Disconnected'}'),
  );

  @override
  Widget build(BuildContext context) => MaterialApp(
    locale: _locale,
    supportedLocales: AckTierLocaleScope.supportedLocales,
    localizationsDelegates: AckTierLocaleScope.delegates,
    home: Scaffold(
      appBar: AppBar(
        title: const Text('AckTier embedded demo'),
        actions: [
          CockpitLanguageButton(
            onLocaleChanged: (locale) => setState(() => _locale = locale),
          ),
        ],
      ),
      body: widget.mobile
          ? MobileNodePage(
              backend: _mobile,
              vpn: _mobile,
              showExitInfo: false,
              capabilities: const {NodeCapability.nodes},
              configBuilder: _configuration,
            )
          : const Padding(
              padding: EdgeInsets.all(16),
              child: AckTierWorkbenchLayout(
                maxWidth: double.infinity,
                padding: EdgeInsets.zero,
                child: DesktopPages(),
              ),
            ),
    ),
  );
}

const _demoStatus = <String, dynamic>{
  'state': 'Running',
  'networkAuthorized': true,
  'selfName': 'embedded-demo',
  'ipv4': '192.0.2.10',
  'peers': <Json>[],
};

class _DemoMobile implements MobileNodeBackend, MobileVpnControl {
  bool _connected = false;

  Json get _status => {
    'ready': true,
    'running': _connected,
    'connected': _connected,
    'authorized': _connected,
    if (_connected) 'interface': {'ipv4': '192.0.2.10/32'},
    if (_connected) 'nodeStatus': _demoStatus,
  };

  @override
  Future<Json> invokeStatus(String command, [Object? arguments]) async {
    if (command != 'status') throw UnsupportedError(command);
    return _status;
  }

  @override
  Future<MobileNodeReply> rpc(String action, [Json payload = const {}]) async =>
      throw UnsupportedError(action);

  @override
  Future<Json> connect() async {
    _connected = true;
    return _status;
  }

  @override
  Future<Json> disconnect() async {
    _connected = false;
    return _status;
  }
}
