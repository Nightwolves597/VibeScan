import 'package:flutter/widgets.dart';
import 'package:responsive_framework/responsive_framework.dart';

const double kMobileMaxWidth = 450;
const double kTabletMaxWidth = 800;
const double kDesktopMaxWidth = 1920;

/// Sidebar at or above this width, bottom NavigationBar below (spec section 5).
const double kRailMinWidth = 800;

/// MaxWidthBox limit for page content (contract).
const double kContentMaxWidth = 1400;

/// responsive_framework breakpoints exactly as the contract lists them.
final List<Breakpoint> appBreakpoints = <Breakpoint>[
  const Breakpoint(start: 0, end: kMobileMaxWidth, name: MOBILE),
  const Breakpoint(
    start: kMobileMaxWidth + 1,
    end: kTabletMaxWidth,
    name: TABLET,
  ),
  const Breakpoint(
    start: kTabletMaxWidth + 1,
    end: kDesktopMaxWidth,
    name: DESKTOP,
  ),
  const Breakpoint(
    start: kDesktopMaxWidth + 1,
    end: double.infinity,
    name: '4K',
  ),
];

/// Use as `MaterialApp.router(builder: wrapResponsive)`.
Widget wrapResponsive(BuildContext context, Widget? child) {
  return ResponsiveBreakpoints.builder(
    breakpoints: appBreakpoints,
    child: child ?? const SizedBox.shrink(),
  );
}

bool useNavigationRail(BuildContext context) =>
    MediaQuery.sizeOf(context).width >= kRailMinWidth;

bool isCompact(BuildContext context) =>
    MediaQuery.sizeOf(context).width <= kMobileMaxWidth;

EdgeInsets pagePadding(BuildContext context) {
  if (isCompact(context)) return const EdgeInsets.all(16);
  return const EdgeInsets.symmetric(horizontal: 32, vertical: 24);
}
