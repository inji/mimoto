package io.inji.testrig.apirig.mimoto.conformance.core.evidence;

import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import javax.imageio.ImageIO;

/**
 * Renders text into a PNG data URI, for the suite's screenshot placeholders.
 */
public final class EvidenceImageRenderer {
	private static final int WIDTH = 1000;
	private static final int MARGIN = 20;
	private static final int MAX_LINES = 60;

	private EvidenceImageRenderer() {
	}

	/**
	 * Renders the title and text as a PNG image and returns it as a data URI.
	 */
	public static String toPngDataUri(String title, String text) {
		System.setProperty("java.awt.headless", "true");
		Font font = new Font(Font.MONOSPACED, Font.PLAIN, 13);
		Font titleFont = new Font(Font.SANS_SERIF, Font.BOLD, 16);

		BufferedImage probe = new BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB);
		Graphics2D probeGraphics = probe.createGraphics();
		FontMetrics metrics = probeGraphics.getFontMetrics(font);
		List<String> lines = wrap(text == null ? "" : text, metrics, WIDTH - 2 * MARGIN);
		probeGraphics.dispose();

		int lineHeight = metrics.getHeight();
		int height = MARGIN * 3 + 24 + lineHeight * lines.size();
		BufferedImage image = new BufferedImage(WIDTH, height, BufferedImage.TYPE_INT_RGB);
		Graphics2D g = image.createGraphics();
		g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
		g.setColor(Color.WHITE);
		g.fillRect(0, 0, WIDTH, height);
		g.setColor(new Color(0xB00020));
		g.setFont(titleFont);
		g.drawString(title, MARGIN, MARGIN + 16);
		g.setColor(Color.BLACK);
		g.setFont(font);
		int y = MARGIN * 2 + 24;
		for (String line : lines) {
			g.drawString(line, MARGIN, y);
			y += lineHeight;
		}
		g.dispose();

		try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
			ImageIO.write(image, "png", out);
			return "data:image/png;base64," + Base64.getEncoder().encodeToString(out.toByteArray());
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

	/**
	 * Splits the text into lines that fit within maxWidth pixels. Long lines wrap, and the output
	 * stops at MAX_LINES with a "..." line.
	 */
	private static List<String> wrap(String text, FontMetrics metrics, int maxWidth) {
		List<String> lines = new ArrayList<>();
		for (String raw : text.split("\\R")) {
			int start = 0;
			while (start < raw.length() && lines.size() < MAX_LINES) {
				int end = start + fittingPrefixLength(raw, start, metrics, maxWidth);
				lines.add(raw.substring(start, end));
				start = end;
			}
			if (raw.isEmpty()) {
				lines.add("");
			}
			if (lines.size() >= MAX_LINES) {
				lines.add("...");
				break;
			}
		}
		return lines;
	}

	/**
	 * Returns how many characters of the line, counted from start, fit within maxWidth pixels. It
	 * always returns at least 1, even if that character is too wide.
	 */
	private static int fittingPrefixLength(String line, int start, FontMetrics metrics, int maxWidth) {
		int remaining = line.length() - start;
		int low = 1; // Always consume at least one character, even if it is too wide.
		int high = Math.min(remaining, 2);
		// Find an upper bound without measuring the full remaining line.
		while (metrics.stringWidth(line.substring(start, start + high)) <= maxWidth) {
			if (high == remaining) {
				return high;
			}
			low = high;
			high += Math.min(high, remaining - high);
		}
		while (low + 1 < high) {
			int middle = low + (high - low) / 2;
			if (metrics.stringWidth(line.substring(start, start + middle)) <= maxWidth) {
				low = middle;
			} else {
				high = middle;
			}
		}
		return low;
	}
}
