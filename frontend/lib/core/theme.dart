import 'package:flutter/material.dart';

import 'theme/vs_colors.dart';
import 'theme/vs_shapes.dart';
import 'theme/vs_text.dart';

/// Monospace style for code snippets and file locations.
const TextStyle kCodeStyle = TextStyle(
  fontFamily: 'JetBrainsMono',
  fontSize: 13,
  height: 1.45,
);

/// The Material 3 theme for [brightness], built from the [VsColors] roles.
///
/// Menus and popups float, so they take the fill-only glass colour; with
/// [solidMenus] (Glass Off, or the OS asks for reduced transparency) they get
/// the opaque `surface` instead, like every other surface (spec section 4.3).
ThemeData buildTheme([
  Brightness brightness = Brightness.light,
  bool solidMenus = false,
]) {
  final dark = brightness == Brightness.dark;
  final vs = dark ? VsColors.dark : VsColors.light;
  final scheme = ColorScheme(
    brightness: brightness,
    primary: vs.tintFill,
    onPrimary: vs.onTint,
    secondary: vs.tint,
    onSecondary: vs.onTint,
    error: vs.critical,
    onError: dark ? vs.background : Colors.white,
    surface: vs.surface,
    onSurface: vs.label,
    onSurfaceVariant: vs.secondaryLabel,
    outline: vs.tertiaryLabel,
    outlineVariant: vs.separator,
    surfaceContainerLowest: vs.surface,
    surfaceContainerLow: vs.surface,
    surfaceContainer: vs.surface,
    surfaceContainerHigh: vs.surface,
    surfaceContainerHighest: vs.background,
  );
  final menuFill = solidMenus ? vs.surface : vs.glassFill;
  final menuColor = WidgetStatePropertyAll<Color>(menuFill);
  return ThemeData(
    useMaterial3: true,
    colorScheme: scheme,
    scaffoldBackgroundColor: vs.background,
    fontFamily: 'Inter',
    textTheme: textThemeFor(vs),
    materialTapTargetSize: MaterialTapTargetSize.padded,
    extensions: <ThemeExtension<dynamic>>[vs],
    cardTheme: CardThemeData(
      elevation: 0,
      margin: EdgeInsets.zero,
      color: vs.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(VsShapes.panelRadius),
      ),
    ),
    dividerTheme: DividerThemeData(color: vs.separator, thickness: 1),
    popupMenuTheme: PopupMenuThemeData(color: menuFill),
    menuTheme: MenuThemeData(style: MenuStyle(backgroundColor: menuColor)),
    chipTheme: ChipThemeData(
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      side: BorderSide(color: vs.separator),
    ),
    inputDecorationTheme: const InputDecorationTheme(
      border: OutlineInputBorder(),
      isDense: true,
    ),
    navigationRailTheme: NavigationRailThemeData(backgroundColor: vs.surface),
    snackBarTheme: const SnackBarThemeData(behavior: SnackBarBehavior.floating),
  );
}
