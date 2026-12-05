import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import 'src/services/desktop.dart';
import 'src/services/desktop_instance.dart';
import 'src/services/desktop_settings.dart';
import 'src/services/local_node.dart';
import 'src/services/node_backend.dart';
import 'src/services/trusted_backend.dart';
import 'src/services/transport_listeners.dart';
import 'src/ui/cockpit_controls.dart';
import 'src/ui/desktop_tray.dart';
import 'src/ui/desktop_window_frame.dart';
import 'src/ui/mobile_node.dart';
import 'src/ui/standalone_local_node_console.dart';
import 'src/ui/theme.dart';

const _standaloneMobileBridge = MobileVpnBridge();
final _mobileListeners = TransportListenerConfiguration(
  load: () async {
    final reply = await _standaloneMobileBridge.rpc('loadTransportListeners');
    return TransportListeners.fromJson(reply.data! as Map<String, dynamic>);
  },
  save: (values) async {
    await _standaloneMobileBridge.rpc('saveTransportListeners', {
      'transportListeners': values.toJson(),
    });
  },
);

Future<void> main() async {
  DesktopInstance? instance;
  DesktopSettings? settings;
  if (!kIsWeb && supportsLocalDaemon) {
    WidgetsFlutterBinding.ensureInitialized();
    try {
      instance = await DesktopInstance.acquire(
        _desktopInstanceDirectory(),
        onActivate: showDesktopWindow,
      );
      if (instance == null) exit(0);
      settings = DesktopSettings();
    } on FileSystemException catch (error) {
      stderr.writeln('Could not start the AckTier desktop instance: $error');
      exit(1);
    }
  }
  final windowsBinding = instance != null && Platform.isWindows
      ? WidgetsBinding.instance
      : null;
  // Let the caption and tray finish their first-frame setup before Flutter
  // submits a frame to the Windows window.
  windowsBinding?.deferFirstFrame();
  runApp(
    AckTierApp(
      enableDesktopTray: true,
      desktopInstance: instance,
      desktopSettings: settings,
    ),
  );
  if (windowsBinding != null) {
    try {
      showDesktopWindow();
      await windowsBinding.endOfFrame;
    } finally {
      windowsBinding.allowFirstFrame();
    }
  }
}

Directory _desktopInstanceDirectory() {
  final env = Platform.environment;
  final runtime = Platform.isWindows
      ? env['LOCALAPPDATA']
      : (Platform.isLinux ? env['XDG_RUNTIME_DIR'] : null);
  final parent = runtime == null || runtime.trim().isEmpty
      ? File(desktopDaemonStatePath()).parent
      : Directory.fromUri(Directory(runtime).uri.resolve('acktier/'));
  return Directory.fromUri(parent.uri.resolve('desktop-instance/'));
}

class AckTierApp extends StatefulWidget {
  const AckTierApp({
    super.key,
    this.home,
    this.enableDesktopTray = false,
    this.desktopInstance,
    this.desktopSettings,
  });

  final Widget? home;
  final bool enableDesktopTray;
  final DesktopInstance? desktopInstance;
  final DesktopSettings? desktopSettings;

  @override
  State<AckTierApp> createState() => _AckTierAppState();
}

class _AckTierAppState extends State<AckTierApp> {
  ThemeMode _themeMode = ThemeMode.system;
  Locale? _locale;

  @override
  void initState() {
    super.initState();
    if (widget.desktopSettings?.language case final language?) {
      _locale = Locale(language);
    }
    if (widget.desktopSettings?.themeMode case final mode?) {
      _themeMode = switch (mode) {
        'light' => ThemeMode.light,
        'dark' => ThemeMode.dark,
        _ => ThemeMode.system,
      };
    }
  }

  void _setTheme(ThemeMode mode) {
    try {
      widget.desktopSettings?.saveThemeMode(mode.name);
    } on FileSystemException catch (error) {
      stderr.writeln('Could not save the AckTier desktop theme: $error');
    }
    setState(() => _themeMode = mode);
  }

  void _setLocale(Locale? locale) {
    try {
      widget.desktopSettings?.saveLanguage(locale?.languageCode);
    } on FileSystemException catch (error) {
      stderr.writeln('Could not save the AckTier desktop language: $error');
    }
    setState(() => _locale = locale);
  }

  @override
  void dispose() {
    if (widget.desktopInstance case final instance?) {
      unawaited(instance.close());
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'AckTier',
    debugShowCheckedModeBanner: false,
    theme: ackTierTheme(Brightness.light),
    darkTheme: ackTierTheme(Brightness.dark),
    themeMode: _themeMode,
    locale: _locale,
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    supportedLocales: const [Locale('en'), Locale('zh')],
    builder: (_, child) => AppAppearance(
      setTheme: _setTheme,
      setLocale: _setLocale,
      child:
          widget.desktopInstance != null &&
              (Platform.isWindows || Platform.isLinux)
          ? Overlay.wrap(child: DesktopWindowFrame(child: child!))
          : child!,
    ),
    home:
        widget.home ??
        switch (defaultTargetPlatform) {
          TargetPlatform.android ||
          TargetPlatform.iOS when !kIsWeb => MobileNodePage(
            backend: _standaloneMobileBridge,
            vpn: _standaloneMobileBridge,
            transportListeners: _mobileListeners,
            capabilities: mobileNodeCapabilities,
            showAppPreferences: true,
            showCenterAdministration: true,
          ),
          _ => StandaloneLocalNodeConsole(
            enableTray: widget.enableDesktopTray,
            settings: widget.desktopSettings,
          ),
        },
  );
}
