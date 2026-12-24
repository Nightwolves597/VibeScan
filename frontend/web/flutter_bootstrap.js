{{flutter_js}}
{{flutter_build_config}}

// VibeScan runs fully offline: CanvasKit is served by the backend from
// /canvaskit/ (same origin), never from a third-party host. The engine's
// fallback fonts (emoji and other scripts) also point at the same origin; the
// backend answers 404 for them, so no glyph is fetched from a Google host
// (which the CSP would block) and unsupported glyphs simply render as tofu.
_flutter.loader.load({
  onEntrypointLoaded: async function (engineInitializer) {
    const appRunner = await engineInitializer.initializeEngine({
      canvasKitBaseUrl: "/canvaskit/",
      fontFallbackBaseUrl: "/fonts/fallback/",
    });
    await appRunner.runApp();
  },
});
