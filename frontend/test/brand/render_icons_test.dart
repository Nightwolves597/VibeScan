import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/brand/sonar_mark.dart';

// Renders the web icons; the files are written only on CI, where the
// `flutter build web` step then copies them into build/web.
const outputs = <(String, int, bool)>[
  ('web/favicon.png', 32, false),
  ('web/icons/favicon-16.png', 16, false),
  ('web/icons/Icon-192.png', 192, false),
  ('web/icons/Icon-512.png', 512, false),
  ('web/icons/Icon-maskable-192.png', 192, true),
  ('web/icons/Icon-maskable-512.png', 512, true),
];

void main() {
  for (final (path, size, maskable) in outputs) {
    final kind = maskable ? ', maskable' : '';
    testWidgets('renders $path ($size px$kind)', (tester) async {
      final rendered = await tester.runAsync(() async {
        final rec = ui.PictureRecorder();
        paintAppIcon(ui.Canvas(rec), size.toDouble(), maskable: maskable);
        final img = await rec.endRecording().toImage(size, size);
        const raw = ui.ImageByteFormat.rawRgba;
        final pngData = await img.toByteData(format: ui.ImageByteFormat.png);
        final rawData = await img.toByteData(format: raw);
        return (pngData!.buffer.asUint8List(), rawData!.buffer.asUint8List());
      });
      final (png, rgba) = rendered!;
      expect(png.sublist(0, 4), [137, 80, 78, 71]);
      int alphaAt(int x, int y) => rgba[(y * size + x) * 4 + 3];
      // The rounded tile has transparent corners (antialiasing leaves at most
      // a trace of coverage at 16 px); a maskable one is full-bleed.
      final corner = maskable ? equals(255) : lessThan(8);
      expect(alphaAt(0, 0), corner);
      if (size >= 192) {
        // The tip of the left code bracket is white.
        final top = maskable ? 0.25 : 0.19;
        final box = maskable ? 0.5 : 0.62;
        final tipX = (size * (top + box * 18 / 64)).round();
        final tipY = (size * (top + box * 32 / 64)).round();
        final i = (tipY * size + tipX) * 4;
        expect(rgba.sublist(i, i + 4), [255, 255, 255, 255]);
        // Two-tone: the slash is opaque light teal, so at least some
        // stroke pixels carry exactly that colour (and are not white).
        var lightTeal = 0;
        for (var p = 0; p < rgba.length; p += 4) {
          if (rgba[p] == 0xBF &&
              rgba[p + 1] == 0xED &&
              rgba[p + 2] == 0xE6 &&
              rgba[p + 3] == 255) {
            lightTeal++;
          }
        }
        expect(lightTeal, greaterThan(size));
      }
      if (Platform.environment['CI'] == 'true') {
        File(path).writeAsBytesSync(png);
      }
    });
  }
}
