import 'dart:async';
import 'dart:io';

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
    required this.child,
  });

  final bool canStartDaemon;
  final bool canStopDaemon;
  final bool canRestartDaemon;
  final Future<bool> Function(DaemonAction action) onDaemonAction;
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
  final _items = <String, tray.MenuItem>{};

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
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
      icon.setTooltip('AckTier');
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
    _items['Start acktierd']?.isEnabled = widget.canStartDaemon;
    _items['Stop acktierd']?.isEnabled = widget.canStopDaemon;
    _items['Restart acktierd']?.isEnabled = widget.canRestartDaemon;
    final icon = _icon;
    if (Platform.isLinux && icon?.isVisible() == true) {
      // Linux panel clients cache the D-Bus menu layout. Reattaching it emits
      // LayoutUpdated so newly enabled items become clickable in the panel.
      icon!.setContextMenu(_menu);
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // Subscribe before the first frame; the menu also follows locale changes.
    Localizations.localeOf(context);
    _syncMenu();
  }

  @override
  void didUpdateWidget(DesktopTray oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.canStartDaemon != widget.canStartDaemon ||
        oldWidget.canStopDaemon != widget.canStopDaemon ||
        oldWidget.canRestartDaemon != widget.canRestartDaemon) {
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
