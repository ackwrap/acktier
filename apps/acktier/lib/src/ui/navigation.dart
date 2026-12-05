import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'brand.dart';
import 'cockpit_controls.dart';
import 'theme.dart';

class AppDestination {
  const AppDestination(this.title, this.icon, this.page, {this.desktopTitle});

  final String title;
  final String? desktopTitle;
  final IconData icon;
  final Widget page;

  String label(bool desktop) => desktop ? (desktopTitle ?? title) : title;
}

class AdaptiveNavigation extends StatefulWidget {
  const AdaptiveNavigation({
    super.key,
    required this.title,
    required this.destinations,
    this.actions = const [],
    this.connectedHost,
    this.connectionLabel = 'Connected',
    this.quickDestination,
    this.selectedIndex,
    this.onSelectedIndexChanged,
    this.showAppearance = true,
    this.nodeWorkbench = false,
  });

  final String title;
  final List<AppDestination> destinations;
  final List<Widget> actions;
  final String? connectedHost;
  final String connectionLabel;
  final String? quickDestination;
  final int? selectedIndex;
  final ValueChanged<int>? onSelectedIndexChanged;
  final bool showAppearance;
  final bool nodeWorkbench;

  @override
  State<AdaptiveNavigation> createState() => _AdaptiveNavigationState();
}

class _AdaptiveNavigationState extends State<AdaptiveNavigation> {
  int _index = 0;

  void _select(int next) {
    if (widget.onSelectedIndexChanged != null) {
      widget.onSelectedIndexChanged!(next);
    } else {
      setState(() => _index = next);
    }
  }

  @override
  Widget build(BuildContext context) {
    final desktop = isDesktopConsole(context);
    final rawIndex = widget.selectedIndex ?? _index;
    final index = rawIndex >= widget.destinations.length || rawIndex < 0
        ? 0
        : rawIndex;
    final quickIndex = widget.quickDestination == null
        ? -1
        : widget.destinations.indexWhere(
            (destination) => destination.title == widget.quickDestination,
          );
    final page = IndexedStack(
      index: index,
      children: [
        for (final destination in widget.destinations)
          KeyedSubtree(
            key: ValueKey(destination.title),
            child: destination.page,
          ),
      ],
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        final compact =
            constraints.maxWidth < 700 || constraints.maxHeight < 420;
        if (compact) {
          final p = CockpitPalette.of(context);
          return Scaffold(
            appBar: AppBar(
              title: Row(
                mainAxisSize: MainAxisSize.min,
                spacing: 8,
                children: [
                  const BrandMark(size: 24),
                  Flexible(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          tr(context, widget.title),
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context).textTheme.titleMedium
                              ?.copyWith(fontWeight: FontWeight.w700),
                        ),
                        if (widget.connectedHost != null)
                          Row(
                            mainAxisSize: MainAxisSize.min,
                            spacing: 4,
                            children: [
                              Container(
                                width: 6,
                                height: 6,
                                decoration: BoxDecoration(
                                  color: p.ok,
                                  shape: BoxShape.circle,
                                ),
                              ),
                              Flexible(
                                child: Text(
                                  widget.connectedHost!,
                                  overflow: TextOverflow.ellipsis,
                                  style: Theme.of(context).textTheme.bodySmall
                                      ?.copyWith(fontSize: 11, color: p.muted),
                                ),
                              ),
                            ],
                          ),
                      ],
                    ),
                  ),
                ],
              ),
              actions: [
                if (widget.showAppearance)
                  const CockpitThemeToggle(compact: true),
                const SizedBox(width: 4),
                ...widget.actions,
                const SizedBox(width: 6),
              ],
            ),
            body: page,
            bottomNavigationBar: widget.destinations.length < 2
                ? null
                : DecoratedBox(
                    decoration: BoxDecoration(
                      border: Border(top: BorderSide(color: p.border)),
                    ),
                    child: NavigationBar(
                      selectedIndex: index,
                      onDestinationSelected: _select,
                      destinations: [
                        for (final destination in widget.destinations)
                          NavigationDestination(
                            icon: Icon(destination.icon),
                            label: tr(context, destination.title),
                          ),
                      ],
                    ),
                  ),
          );
        }

        return Scaffold(
          appBar: PreferredSize(
            preferredSize: Size.fromHeight(desktop ? 58 : 64),
            child: _TopBar(
              availableWidth: constraints.maxWidth,
              desktop: desktop,
              connectedHost: widget.connectedHost,
              connectionLabel: widget.connectionLabel,
              destinations: widget.destinations,
              selectedIndex: index,
              onSelect: _select,
              onQuickOpen: quickIndex >= 0 ? () => _select(quickIndex) : null,
              actions: widget.actions,
              showAppearance: widget.showAppearance,
              nodeWorkbench: widget.nodeWorkbench,
            ),
          ),
          body: page,
        );
      },
    );
  }
}

class _TopBar extends StatelessWidget {
  const _TopBar({
    required this.availableWidth,
    required this.desktop,
    required this.connectedHost,
    required this.connectionLabel,
    required this.destinations,
    required this.selectedIndex,
    required this.onSelect,
    required this.onQuickOpen,
    required this.actions,
    required this.showAppearance,
    required this.nodeWorkbench,
  });

  final double availableWidth;
  final bool desktop;
  final String? connectedHost;
  final String connectionLabel;
  final List<AppDestination> destinations;
  final int selectedIndex;
  final ValueChanged<int> onSelect;
  final VoidCallback? onQuickOpen;
  final List<Widget> actions;
  final bool showAppearance;
  final bool nodeWorkbench;

  @override
  Widget build(BuildContext context) {
    final width = availableWidth;
    final p = CockpitPalette.of(context);
    final reserveStatus = width >= 1120;
    final showQuick = onQuickOpen != null && width >= 980;
    final showTheme = showAppearance && width >= 660;
    final nodeDesktop = nodeWorkbench && desktop;
    final tabs = SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: Row(
        mainAxisSize: MainAxisSize.min,
        spacing: desktop ? 4 : 6,
        children: [
          for (var i = 0; i < destinations.length; i++)
            _TopNavTab(
              label: tr(context, destinations[i].label(desktop)),
              selected: i == selectedIndex,
              onTap: () => onSelect(i),
            ),
        ],
      ),
    );

    return Material(
      color: p.sidebar,
      child: DecoratedBox(
        decoration: BoxDecoration(
          border: Border(bottom: BorderSide(color: p.sidebarDivider)),
        ),
        child: SafeArea(
          bottom: false,
          child: Center(
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: nodeDesktop
                    ? nodeWorkbenchWidth + 2 * nodeWorkbenchGutter
                    : (desktop ? desktopContentWidth : 1280),
              ),
              child: Padding(
                padding: EdgeInsets.symmetric(
                  horizontal: nodeDesktop
                      ? (width >= 800 ? nodeWorkbenchGutter : 14)
                      : (desktop ? desktopGutter : 20),
                ),
                child: Row(
                  children: [
                    BrandLockup(
                      markSize: nodeDesktop ? 30 : (desktop ? 26 : 28),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: LayoutBuilder(
                        builder: (context, size) {
                          // Keep both gaps stable when the node connects or changes address.
                          final sideWidth = reserveStatus
                              ? (size.maxWidth * .2).clamp(0.0, 168.0)
                              : 0.0;
                          return Row(
                            children: [
                              Expanded(
                                child: reserveStatus && connectedHost != null
                                    ? _ConnectionPill(
                                        host: connectedHost!,
                                        label: connectionLabel,
                                      )
                                    : const SizedBox.shrink(),
                              ),
                              ConstrainedBox(
                                constraints: BoxConstraints(
                                  maxWidth: size.maxWidth - 2 * sideWidth,
                                ),
                                child: tabs,
                              ),
                              const Spacer(),
                            ],
                          );
                        },
                      ),
                    ),
                    const SizedBox(width: 10),
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      spacing: 8,
                      children: [
                        if (showTheme) const CockpitThemeToggle(compact: true),
                        if (showQuick)
                          OutlinedButton.icon(
                            onPressed: onQuickOpen,
                            style: compactCockpitButtonStyle(context),
                            icon: const Icon(Icons.bolt_rounded, size: 15),
                            label: Text(tr(context, 'Quick enrollment')),
                          ),
                        ...actions,
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ConnectionPill extends StatelessWidget {
  const _ConnectionPill({required this.host, required this.label});

  final String host;
  final String label;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final description = '${tr(context, label)} · $host';
    final badge = Tooltip(
      message: description,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: p.okSoft,
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: p.ok.withValues(alpha: .26)),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            spacing: 6,
            children: [
              Container(
                width: 7,
                height: 7,
                decoration: BoxDecoration(color: p.ok, shape: BoxShape.circle),
              ),
              Flexible(
                child: Text(
                  description,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    color: p.ok,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
    return Padding(
      padding: const EdgeInsetsDirectional.only(end: 12),
      child: Align(
        alignment: AlignmentDirectional.centerStart,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 223),
          child: badge,
        ),
      ),
    );
  }
}

class _TopNavTab extends StatefulWidget {
  const _TopNavTab({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  State<_TopNavTab> createState() => _TopNavTabState();
}

class _TopNavTabState extends State<_TopNavTab> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final selected = widget.selected;
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() => _hovered = false),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: widget.onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 150),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
            alignment: Alignment.center,
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(10),
              color: selected
                  ? (p.isDark ? null : p.sidebarActive)
                  : _hovered
                  ? p.sidebarHover
                  : Colors.transparent,
              gradient: selected && p.isDark
                  ? const LinearGradient(
                      begin: AlignmentDirectional.centerStart,
                      end: AlignmentDirectional.centerEnd,
                      colors: [Color(0xFF30251E), Color(0xFF343E49)],
                    )
                  : null,
              border: Border.all(
                color: selected ? p.sidebarActiveBorder : Colors.transparent,
              ),
            ),
            child: Text(
              widget.label,
              style: theme.textTheme.labelLarge?.copyWith(
                fontSize: 13,
                fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                color: selected ? p.ink : p.sidebarText,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
