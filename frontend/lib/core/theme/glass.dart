import 'dart:ui' show ImageFilter;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../appearance.dart';
import 'vs_colors.dart';
import 'vs_shapes.dart';

/// Where a surface sits: floating (toasts, percentage pill, Cancel, dialogs)
/// or structural (sidebar and grouped panels).
enum GlassPlacement { floating, structural }

/// Whether a surface at [placement] is frosted for the chosen [level]: never
/// when transparency is reduced or the level is `off`; the `floating` level
/// frosts floating surfaces only; `everywhere` frosts both.
bool glassEnabled(
  GlassLevel level,
  GlassPlacement placement, {
  required bool reduceTransparency,
}) {
  if (reduceTransparency) return false;
  return switch (level) {
    GlassLevel.off => false,
    GlassLevel.floating => placement == GlassPlacement.floating,
    GlassLevel.everywhere => true,
  };
}

/// Backdrop blur radius of a glass surface.
const double kGlassBlurSigma = 18;

/// Backdrop saturation boost of a glass surface (plan-chosen).
const double kGlassSaturation = 1.8;

/// The 4x5 colour matrix (row-major) that scales saturation by [s]; 1 is the
/// identity, 0 is luminance grey (Rec. 709 weights).
List<double> saturationMatrix(double s) {
  const lr = 0.2126;
  const lg = 0.7152;
  const lb = 0.0722;
  return <double>[
    lr * (1 - s) + s,
    lg * (1 - s),
    lb * (1 - s),
    0,
    0,
    lr * (1 - s),
    lg * (1 - s) + s,
    lb * (1 - s),
    0,
    0,
    lr * (1 - s),
    lg * (1 - s),
    lb * (1 - s) + s,
    0,
    0,
    0,
    0,
    0,
    1,
    0,
  ];
}

/// A surface that is frosted glass when [glassEnabled] says so, and the
/// solid `surface` panel otherwise. Both keep [borderRadius].
class GlassSurface extends ConsumerWidget {
  const GlassSurface({
    super.key,
    required this.child,
    this.placement = GlassPlacement.floating,
    this.borderRadius = const BorderRadius.all(Radius.circular(14)),
    this.padding = EdgeInsets.zero,
  });

  final Widget child;
  final GlassPlacement placement;
  final BorderRadius borderRadius;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final colors = VsColors.of(context);
    final level = ref.watch(appearanceProvider.select((a) => a.glass));
    final reduce = ref.watch(reduceTransparencyProvider);
    final content = Padding(padding: padding, child: child);
    if (!glassEnabled(level, placement, reduceTransparency: reduce)) {
      final light = Theme.of(context).brightness == Brightness.light;
      return DecoratedBox(
        decoration: BoxDecoration(
          color: colors.surface,
          borderRadius: borderRadius,
          border: Border.all(color: colors.separator),
          boxShadow: light ? VsShapes.lightShadow : null,
        ),
        child: content,
      );
    }
    return RepaintBoundary(
      child: ClipRRect(
        borderRadius: borderRadius,
        child: BackdropFilter(
          filter: ImageFilter.compose(
            outer: ColorFilter.matrix(saturationMatrix(kGlassSaturation)),
            inner: ImageFilter.blur(
              sigmaX: kGlassBlurSigma,
              sigmaY: kGlassBlurSigma,
            ),
          ),
          child: DecoratedBox(
            decoration: BoxDecoration(
              color: colors.glassFill,
              borderRadius: borderRadius,
              border: Border.all(color: colors.glassHairline),
            ),
            child: content,
          ),
        ),
      ),
    );
  }
}

/// A dialog that floats on a [GlassSurface]; [builder] supplies its content.
Future<T?> showVsDialog<T>(
  BuildContext context, {
  required WidgetBuilder builder,
}) {
  return showDialog<T>(
    context: context,
    builder: (c) => Dialog(
      backgroundColor: Colors.transparent,
      elevation: 0,
      child: GlassSurface(child: builder(c)),
    ),
  );
}
