import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart' as desktop;

import '../l10n.dart';
import 'theme.dart';

class DesktopWindowFrame extends StatefulWidget {
  const DesktopWindowFrame({super.key, required this.child});

  final Widget child;

  @override
  State<DesktopWindowFrame> createState() => _DesktopWindowFrameState();
}

class _DesktopWindowFrameState extends State<DesktopWindowFrame> {
  desktop.Window? _window;
  desktop.ListenerId? _listener;
  desktop.TitleBarStyle? _originalStyle;
  bool _maximized = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (Platform.isWindows) {
        await WidgetsBinding.instance.waitUntilFirstFrameRasterized;
      }
      if (mounted) _installCaption();
    });
  }

  void _installCaption() {
    final window = desktop.WindowManager.instance.getCurrent();
    if (window == null) return;
    final style = window.titleBarStyle;
    window.titleBarStyle = desktop.TitleBarStyle.hidden;
    if (window.titleBarStyle != desktop.TitleBarStyle.hidden) {
      window.dispose();
      return;
    }
    _listener = window.addListener((event) {
      if (!mounted) return;
      if (event is desktop.WindowMaximizedEvent ||
          event is desktop.WindowRestoredEvent) {
        setState(() => _maximized = window.isMaximized);
      }
    });
    _originalStyle = style;
    setState(() {
      _window = window;
      _maximized = window.isMaximized;
    });
  }

  @override
  void dispose() {
    if (_window case final window?) {
      if (_listener case final listener?) window.removeListener(listener);
      if (_originalStyle case final style?) window.titleBarStyle = style;
      window.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final window = _window;
    if (window == null) return widget.child;
    return desktop.VirtualWindowFrame(
      window: window,
      child: Column(
        children: [
          Material(
            color: CockpitPalette.of(context).sidebar,
            child: SizedBox(
              height: 32,
              child: Row(
                children: [
                  Expanded(
                    child: desktop.DragToMoveArea(
                      window: window,
                      child: const SizedBox.expand(),
                    ),
                  ),
                  _CaptionButton(
                    label: 'Minimize',
                    icon: Icons.remove_rounded,
                    color: const Color(0xFFFFBD2E),
                    onPressed: window.minimize,
                  ),
                  desktop.MaximizeButtonArea(
                    window: window,
                    child: _CaptionButton(
                      label: _maximized ? 'Restore window' : 'Maximize',
                      icon: _maximized
                          ? Icons.filter_none_rounded
                          : Icons.crop_square_rounded,
                      color: const Color(0xFF28C840),
                      onPressed: () {
                        if (window.isMaximized) {
                          window.unmaximize();
                        } else {
                          window.maximize();
                        }
                      },
                    ),
                  ),
                  _CaptionButton(
                    label: 'Close',
                    icon: Icons.close_rounded,
                    color: const Color(0xFFFF5F57),
                    onPressed: window.close,
                  ),
                  const SizedBox(width: 8),
                ],
              ),
            ),
          ),
          Expanded(child: widget.child),
        ],
      ),
    );
  }
}

class _CaptionButton extends StatelessWidget {
  const _CaptionButton({
    required this.label,
    required this.icon,
    required this.color,
    required this.onPressed,
  });

  final String label;
  final IconData icon;
  final Color color;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    return IconButton(
      tooltip: tr(context, label),
      onPressed: onPressed,
      style: ButtonStyle(
        fixedSize: const WidgetStatePropertyAll(Size.square(24)),
        minimumSize: const WidgetStatePropertyAll(Size.zero),
        padding: const WidgetStatePropertyAll(EdgeInsets.zero),
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
        overlayColor: const WidgetStatePropertyAll(Colors.transparent),
        iconColor: WidgetStateProperty.resolveWith(
          (states) =>
              states.contains(WidgetState.hovered) ||
                  states.contains(WidgetState.focused) ||
                  states.contains(WidgetState.pressed)
              ? const Color(0xC6000000)
              : Colors.transparent,
        ),
      ),
      icon: Container(
        width: 13,
        height: 13,
        alignment: Alignment.center,
        decoration: BoxDecoration(color: color, shape: BoxShape.circle),
        child: Icon(icon, size: 9),
      ),
    );
  }
}
