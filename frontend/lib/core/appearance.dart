import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'platform_prefs.dart';
import 'providers.dart';

/// How much glass the UI uses (`settings.glass`).
enum GlassLevel { off, floating, everywhere }

ThemeMode themeModeFrom(String? v) {
  if (v == 'light') return ThemeMode.light;
  if (v == 'dark') return ThemeMode.dark;
  return ThemeMode.system;
}

GlassLevel glassLevelFrom(String? v) {
  if (v == 'off') return GlassLevel.off;
  if (v == 'everywhere') return GlassLevel.everywhere;
  return GlassLevel.floating;
}

String themeModeValue(ThemeMode m) => m.name;

String glassLevelValue(GlassLevel g) => g.name;

/// The appearance settings the whole app reads.
@immutable
class Appearance {
  const Appearance({
    this.themeMode = ThemeMode.system,
    this.glass = GlassLevel.floating,
    this.displayName = '',
  });

  final ThemeMode themeMode;
  final GlassLevel glass;
  final String displayName;

  @override
  bool operator ==(Object other) =>
      other is Appearance &&
      other.themeMode == themeMode &&
      other.glass == glass &&
      other.displayName == displayName;

  @override
  int get hashCode => Object.hash(themeMode, glass, displayName);
}

/// From the loaded settings; defaults while loading or after an error.
final appearanceProvider = Provider<Appearance>((ref) {
  final settings = ref.watch(settingsProvider).value;
  if (settings == null) return const Appearance();
  return Appearance(
    themeMode: themeModeFrom(settings.theme),
    glass: glassLevelFrom(settings.glass),
    displayName: settings.displayName,
  );
});

bool _systemReducedTransparency(Ref ref) => prefersReducedTransparency();

/// Overridden in tests; on web reads `prefers-reduced-transparency`.
final reduceTransparencyProvider = Provider<bool>(_systemReducedTransparency);

/// Overridden in tests for deterministic greetings and relative times.
final clockProvider = Provider<DateTime Function()>((_) => DateTime.now);
