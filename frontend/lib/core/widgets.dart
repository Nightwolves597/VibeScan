import 'package:flutter/material.dart';

import 'api_client.dart';
import 'models.dart';

/// Error presentation shared by every page: message + plain-language hint.
/// The text is escaped because API messages can echo uploaded file names.
class ErrorCard extends StatelessWidget {
  const ErrorCard({
    super.key,
    required this.error,
    this.onRetry,
    this.title = 'Something went wrong',
  });

  final Object error;
  final VoidCallback? onRetry;
  final String title;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final message = switch (error) {
      final ApiException e => e.display,
      _ => error.toString(),
    };
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.error_outline, color: theme.colorScheme.error),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(title, style: theme.textTheme.titleMedium),
                ),
              ],
            ),
            const SizedBox(height: 8),
            SelectableText(escapeControlChars(message, keepWhitespace: true)),
            if (onRetry != null) ...[
              const SizedBox(height: 8),
              TextButton.icon(
                onPressed: onRetry,
                icon: const Icon(Icons.refresh),
                label: const Text('Try again'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class SectionTitle extends StatelessWidget {
  const SectionTitle(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Text(text, style: Theme.of(context).textTheme.titleLarge),
    );
  }
}

/// Newest scan that finished with a summary (the list is newest first).
ScanSummary? latestCompleted(List<ScanSummary> scans) {
  for (final s in scans) {
    if (s.status == 'done' && s.summary != null) return s;
  }
  return null;
}
