import 'package:flutter/material.dart';

import '../../core/theme/vs_panel.dart';

/// A [VsPanel] whose list tiles (ListTile, CheckboxListTile, ExpansionTile) can paint ink:
/// they need a Material between them and the panel's coloured box.
class TilePanel extends StatelessWidget {
  const TilePanel({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
  });

  final Widget child;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context) {
    return VsPanel(
      padding: padding,
      child: Material(type: MaterialType.transparency, child: child),
    );
  }
}
