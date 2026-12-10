import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:flutter/services.dart' show appBuildName;
import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

import '../l10n.dart';
import '../services/desktop_release.dart';
import '../services/desktop_settings.dart';
import 'cockpit_controls.dart';

class DesktopUpdates extends StatefulWidget {
  const DesktopUpdates({
    super.key,
    required this.settings,
    required this.child,
    this.fetch = fetchDesktopRelease,
    this.version = appBuildName,
  });

  final DesktopSettings settings;
  final Widget child;
  final Future<DesktopRelease> Function() fetch;
  final String? version;

  @override
  State<DesktopUpdates> createState() => _DesktopUpdatesState();
}

class _DesktopUpdatesState extends State<DesktopUpdates> {
  static const interval = Duration(days: 1);
  late bool _enabled = widget.settings.automaticUpdates;
  Timer? _timer;
  var _generation = 0;
  bool _busy = false;
  bool _failed = false;
  String? _installed;
  DesktopRelease? _update;
  String? _dismissed;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _enabled) unawaited(_check(useCache: true));
    });
  }

  (DesktopRelease, DateTime)? _cached() {
    final data = widget.settings.lastReleaseCheck;
    if (data == null) return null;
    try {
      final time = DateTime.parse(data['checkedAt'] as String);
      final age = DateTime.now().difference(time);
      if (age.isNegative || age >= interval) return null;
      return (DesktopRelease.fromJson(data), time.add(interval));
    } on FormatException {
      return null;
    } on TypeError {
      return null;
    }
  }

  Future<void> _check({bool manual = false, bool useCache = false}) async {
    if (_busy || (!manual && !_enabled)) return;
    _timer?.cancel();
    final generation = ++_generation;
    setState(() {
      _busy = true;
      _failed = false;
    });
    var retry = const Duration(hours: 1);
    try {
      final installed = widget.version;
      if (installed == null) throw const FormatException('Missing build name');
      final cached = useCache ? _cached() : null;
      final release = cached?.$1 ?? await widget.fetch();
      if (!mounted || generation != _generation) return;
      final newer = release.newerThan(installed);
      final now = DateTime.now().toUtc();
      if (cached == null) {
        try {
          widget.settings.saveReleaseCheck({
            ...release.toJson(),
            'checkedAt': now.toIso8601String(),
          });
        } on IOException {
          // A read-only profile can still display the result for this session.
        }
      }
      retry = cached == null ? interval : cached.$2.difference(now);
      _installed = installed;
      _update = newer ? release : null;
      if (manual) _dismissed = null;
    } catch (_) {
      if (mounted && generation == _generation) _failed = true;
    } finally {
      if (mounted && generation == _generation) {
        setState(() => _busy = false);
        if (_enabled) _timer = Timer(retry, _check);
      }
    }
  }

  void _setEnabled(bool enabled) {
    try {
      widget.settings.saveAutomaticUpdates(enabled);
    } on IOException {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(tr(context, 'Could not save update preferences.')),
        ),
      );
      return;
    }
    _timer?.cancel();
    ++_generation;
    setState(() {
      _enabled = enabled;
      _busy = false;
      _failed = false;
      _dismissed = enabled ? null : _update?.tag;
    });
    if (enabled) unawaited(_check(useCache: true));
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _open(Uri uri) async {
    try {
      if (await launchUrl(uri, mode: LaunchMode.externalApplication)) return;
    } catch (_) {
      // Report both rejected launches and missing platform handlers.
    }
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(tr(context, 'Could not open the browser.'))),
      );
    }
  }

  void _downloads(DesktopRelease release) {
    showDialog<void>(
      context: context,
      builder: (context) {
        final packages = release.downloads(Abi.current());
        return AlertDialog(
          title: Text('${tr(context, 'Update available')}: ${release.tag}'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('${tr(context, 'Installed version')}: $_installed'),
              const SizedBox(height: 12),
              Text(
                tr(
                  context,
                  packages.isEmpty
                      ? 'See the release page for available packages.'
                      : 'Download a package for this computer:',
                ),
              ),
              Wrap(
                spacing: 8,
                children: [
                  for (final entry in packages.entries)
                    TextButton(
                      onPressed: () => _open(entry.value),
                      child: Text(entry.key),
                    ),
                ],
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => _open(release.releasePage),
              child: Text(tr(context, 'Release notes')),
            ),
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(tr(context, 'Close')),
            ),
          ],
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final update = _update;
    final controls = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(tr(context, 'Automatically check for updates')),
          subtitle: Text(
            tr(
              context,
              'Check GitHub for a stable desktop release once a day.',
            ),
          ),
          value: _enabled,
          onChanged: _setEnabled,
        ),
        Wrap(
          spacing: 10,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            OutlinedButton(
              onPressed: _busy ? null : () => _check(manual: true),
              child: Text(
                tr(
                  context,
                  _busy ? 'Checking for updates…' : 'Check for updates',
                ),
              ),
            ),
            if (_failed)
              Text(tr(context, 'Update check failed. Try again later.')),
            if (!_failed && !_busy && _installed != null && update == null)
              Text('${tr(context, 'Up to date')}: $_installed'),
            if (update != null)
              TextButton(
                onPressed: () => _downloads(update),
                child: Text('${tr(context, 'View update')} ${update.tag}'),
              ),
          ],
        ),
      ],
    );
    return AppUpdatePreferences(
      controls: controls,
      child: Column(
        children: [
          if (update != null && _dismissed != update.tag)
            Material(
              color: Theme.of(context).colorScheme.secondaryContainer,
              child: SafeArea(
                bottom: false,
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  child: Row(
                    children: [
                      Expanded(
                        child: Text(
                          '${tr(context, 'Update available')}: ${update.tag}',
                        ),
                      ),
                      TextButton(
                        onPressed: () => _downloads(update),
                        child: Text(tr(context, 'View update')),
                      ),
                      IconButton(
                        tooltip: tr(context, 'Close'),
                        icon: const Icon(Icons.close),
                        onPressed: () =>
                            setState(() => _dismissed = update.tag),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          Expanded(child: widget.child),
        ],
      ),
    );
  }
}
