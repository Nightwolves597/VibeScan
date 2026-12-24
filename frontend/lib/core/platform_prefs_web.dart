import 'package:web/web.dart' as web;

/// Flutter exposes no reduce-transparency flag, so read the media query
/// (false where the browser does not support it).
bool prefersReducedTransparency() {
  const media = '(prefers-reduced-transparency: reduce)';
  return web.window.matchMedia(media).matches;
}
