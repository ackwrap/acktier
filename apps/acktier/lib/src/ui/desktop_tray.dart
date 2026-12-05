import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tray_manager/tray_manager.dart' as tray;
import 'package:window_manager/window_manager.dart' as desktop;

import '../l10n.dart';
import '../services/daemon_service.dart';

void showDesktopWindow([desktop.Window? window]) {
  final current = window ?? desktop.WindowManager.instance.getCurrent();
  if (current == null) return;
  try {
    if (current.isMinimized) current.restore();
    current.show();
    current.focus();
  } finally {
    if (window == null) current.dispose();
  }
}

class DesktopTray extends StatefulWidget {
  const DesktopTray({
    super.key,
    required this.canStartDaemon,
    required this.canStopDaemon,
    required this.canRestartDaemon,
    required this.onDaemonAction,
    this.statusSummary,
    this.virtualIp,
    required this.child,
  });

  final bool canStartDaemon;
  final bool canStopDaemon;
  final bool canRestartDaemon;
  final Future<bool> Function(DaemonAction action) onDaemonAction;
  final String? statusSummary;
  final String? virtualIp;
  final Widget child;

  @override
  State<DesktopTray> createState() => _DesktopTrayState();
}

class _DesktopTrayState extends State<DesktopTray> {
  desktop.Window? _window;
  desktop.ListenerId? _windowListener;
  bool _exiting = false;
  tray.TrayIcon? _icon;
  tray.Menu? _menu;
  tray.MenuItem? _statusItem;
  tray.MenuItem? _copyIpItem;
  final _items = <String, tray.MenuItem>{};

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (Platform.isWindows) {
        await WidgetsBinding.instance.waitUntilFirstFrameRasterized;
      }
      if (mounted) _install();
    });
  }

  void _install() {
    try {
      final windows = desktop.WindowManager.instance;
      _window = windows.getCurrent();
      final window = _window;
      final image = tray.ImageAsset.fromAsset('assets/acktier-mark.png');
      _icon = tray.TrayIcon.create();
      _menu = tray.Menu.create();
      final icon = _icon;
      final menu = _menu;
      if (window == null || image == null || icon == null || menu == null) {
        _disposeTray();
        return;
      }

      _statusItem = tray.MenuItem.createWithLabelAndType(
        _formattedStatusLine(),
        tray.MenuItemType.normal,
      );
      if (_statusItem != null) {
        _statusItem!.isEnabled = false;
        menu.addItem(_statusItem!);
      }
      _copyIpItem = tray.MenuItem.createWithLabelAndType(
        _copyIpLabel(),
        tray.MenuItemType.normal,
      );
      if (_copyIpItem != null) {
        _copyIpItem!.addListener((event) {
          final ip = widget.virtualIp;
          if (mounted &&
              event is tray.MenuItemClickedEvent &&
              ip != null &&
              ip.isNotEmpty) {
            unawaited(Clipboard.setData(ClipboardData(text: ip)));
          }
        });
        menu.addItem(_copyIpItem!);
      }
      menu.addSeparator();

      _addItem('Show AckTier', _showWindow);
      _addItem('Hide window', () => _appWindow()?.hide());
      menu.addSeparator();
      _addItem(
        'Start acktierd',
        () => unawaited(_handleDaemon(DaemonAction.start)),
      );
      _addItem(
        'Stop acktierd',
        () => unawaited(_handleDaemon(DaemonAction.stop)),
      );
      _addItem(
        'Restart acktierd',
        () => unawaited(_handleDaemon(DaemonAction.restart)),
      );
      menu.addSeparator();
      _addItem('Exit AckTier', _exit);
      _syncMenu();

      icon.icon = image;
      icon.setTooltip(_tooltipText());
      icon.setContextMenu(menu);
      icon.setContextMenuTrigger(
        Platform.isWindows
            ? tray.ContextMenuTrigger.rightClicked
            : tray.ContextMenuTrigger.clicked,
      );
      if (Platform.isWindows) {
        icon.addListener((event) {
          if (event is tray.TrayIconClickedEvent) _showWindow();
        });
      }
      if (!icon.setVisible(true)) {
        _disposeTray();
        return;
      }
      _windowListener = window.addListener((event) {
        if (event case desktop.WindowCloseRequestedEvent(:final request)
            when mounted && !_exiting && request.cancel()) {
          window.hide();
        }
      });
    } catch (error) {
      _disposeTray();
      debugPrint('Could not initialize the AckTier tray: $error');
    }
  }

  String _formattedStatusLine() {
    final summary = widget.statusSummary;
    final ip = widget.virtualIp;
    final translated = summary != null ? tr(context, summary) : 'AckTier';
    return ip != null && ip.isNotEmpty ? '$translated · $ip' : translated;
  }

  String _copyIpLabel() {
    final ip = widget.virtualIp;
    final base = tr(context, 'Copy virtual IP');
    return ip != null && ip.isNotEmpty ? '$base ($ip)' : base;
  }

  String _tooltipText() {
    final ip = widget.virtualIp;
    if (ip != null && ip.isNotEmpty) return 'AckTier · $ip';
    final summary = widget.statusSummary;
    if (summary != null && summary.isNotEmpty) {
      return 'AckTier · ${tr(context, summary)}';
    }
    return 'AckTier';
  }

  void _addItem(String label, VoidCallback action) {
    final item = tray.MenuItem.createWithLabelAndType(
      tr(context, label),
      tray.MenuItemType.normal,
    );
    if (item == null) return;
    item.addListener((event) {
      if (mounted && event is tray.MenuItemClickedEvent) action();
    });
    _menu!.addItem(item);
    _items[label] = item;
  }

  void _syncMenu() {
    for (final entry in _items.entries) {
      entry.value.label = tr(context, entry.key);
    }
    _statusItem?.label = _formattedStatusLine();
    _copyIpItem
      ?..label = _copyIpLabel()
      ..isEnabled = widget.virtualIp != null && widget.virtualIp!.isNotEmpty;
    _icon?.setTooltip(_tooltipText());
    _items['Start acktierd']?.isEnabled = widget.canStartDaemon;
    _items['Stop acktierd']?.isEnabled = widget.canStopDaemon;
    _items['Restart acktierd']?.isEnabled = widget.canRestartDaemon;
    final icon = _icon;
    if (Platform.isLinux && icon?.isVisible() == true) {
      icon!.setContextMenu(_menu);
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    Localizations.localeOf(context);
    _syncMenu();
  }

  @override
  void didUpdateWidget(DesktopTray oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.canStartDaemon != widget.canStartDaemon ||
        oldWidget.canStopDaemon != widget.canStopDaemon ||
        oldWidget.canRestartDaemon != widget.canRestartDaemon ||
        oldWidget.statusSummary != widget.statusSummary ||
        oldWidget.virtualIp != widget.virtualIp) {
      _syncMenu();
    }
  }

  desktop.Window? _appWindow() =>
      _window ??= desktop.WindowManager.instance.getCurrent();

  void _showWindow() {
    final window = _appWindow();
    if (window != null) showDesktopWindow(window);
  }

  Future<void> _handleDaemon(DaemonAction action) async {
    final enabled = switch (action) {
      DaemonAction.start => widget.canStartDaemon,
      DaemonAction.stop => widget.canStopDaemon,
      DaemonAction.restart => widget.canRestartDaemon,
    };
    if (!enabled) return;
    final success = await widget.onDaemonAction(action);
    if (!success && mounted) _showWindow();
  }

  void _exit() {
    if (_exiting) return;
    _exiting = true;
    if (_appWindow()?.close() != true) _exiting = false;
  }

  void _disposeTray() {
    _icon?.dispose();
    _icon = null;
    _menu?.dispose();
    _menu = null;
    _statusItem?.dispose();
    _statusItem = null;
    _copyIpItem?.dispose();
    _copyIpItem = null;
    for (final item in _items.values) {
      item.dispose();
    }
    _items.clear();
    if (_windowListener case final listener?) _window?.removeListener(listener);
    _windowListener = null;
    _window?.dispose();
    _window = null;
  }

  @override
  void dispose() {
    _disposeTray();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
