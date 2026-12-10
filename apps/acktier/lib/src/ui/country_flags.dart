import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

const _family = 'AckTier Country Flags';
final _flagPair = RegExp(r'[\u{1F1E6}-\u{1F1FF}]{2}', unicode: true);
bool _loaded = false;

Future<void> loadDesktopCountryFlags() async {
  final loader = FontLoader(_family)
    ..addFont(rootBundle.load('assets/fonts/NotoColorEmoji-flagsonly.ttf'));
  await loader.load();
  _loaded = true;
}

/// Keep the surrounding typeface, even if it has letter glyphs for the two
/// regional indicators but cannot shape them into a flag.
TextSpan countryFlagText(String text) {
  if (!_loaded) return TextSpan(text: text);
  final spans = <TextSpan>[];
  var offset = 0;
  for (final match in _flagPair.allMatches(text)) {
    if (match.start > offset) {
      spans.add(TextSpan(text: text.substring(offset, match.start)));
    }
    spans.add(
      TextSpan(
        text: match.group(0),
        style: const TextStyle(fontFamily: _family),
      ),
    );
    offset = match.end;
  }
  if (spans.isEmpty) return TextSpan(text: text);
  if (offset < text.length) spans.add(TextSpan(text: text.substring(offset)));
  return TextSpan(children: spans);
}
