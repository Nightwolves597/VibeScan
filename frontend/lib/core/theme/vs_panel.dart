import 'package:flutter/material.dart';

import 'glass.dart';
import 'vs_shapes.dart';

/// A grouped panel: a [GlassSurface] (solid `surface` with a separator edge
/// and, in light mode, a hairline shadow when glass is off or reduced).
/// [floating] panels are floating placement, the rest structural.
class VsPanel extends StatelessWidget {
  const VsPanel({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
    this.floating = false,
    this.radius,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final bool floating;
  final double? radius;

  @override
  Widget build(BuildContext context) {
    return GlassSurface(
      placement: floating ? GlassPlacement.floating : GlassPlacement.structural,
      borderRadius: BorderRadius.circular(radius ?? VsShapes.panelRadius),
      padding: padding,
      child: child,
    );
  }
}
