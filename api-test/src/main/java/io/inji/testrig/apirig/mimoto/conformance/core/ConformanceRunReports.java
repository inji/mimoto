package io.inji.testrig.apirig.mimoto.conformance.core;

import java.io.File;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import io.mosip.testrig.apirig.utils.S3Adapter;

/**
 * Collects one runner invocation's reports under a unique timestamped directory.
 * Files keep their relative paths locally and in S3 so report links continue to work.
 */
public final class ConformanceRunReports {
	public static final String REPORT_DIRECTORY_PARAMETER = "conformance.reportDirectory";
	private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
	private final Path directory;

	private ConformanceRunReports(Path directory) {
		this.directory = directory;
	}

	public static ConformanceRunReports create(Path parent) throws IOException {
		Files.createDirectories(parent);
		Path directory = Files.createTempDirectory(parent, TIMESTAMP.format(LocalDateTime.now()) + "-");
		ConformanceRunReports reports = new ConformanceRunReports(directory);
		reports.writeIndex("RUNNING");
		return reports;
	}

	public Path directory() {
		return directory;
	}

	public Path variantDirectory(String planKey, String variantName) throws IOException {
		Path path = directory.resolve(planKey).resolve(variantName).normalize();
		if (!path.toAbsolutePath().startsWith(directory.toAbsolutePath().normalize())) {
			throw new IOException("Report path must remain inside the run directory");
		}
		return Files.createDirectories(path);
	}

	/**
	 * Links entry-point reports and standalone module logs, rather than listing every HTML asset.
	 * The result describes the rig run; individual suite reports retain their own result vocabulary.
	 */
	public void writeIndex(String status) throws IOException {
		Map<String, List<Path>> groups = new LinkedHashMap<>();
		for (Path file : files()) {
			if (file.equals(directory.resolve("index.html"))) {
				continue;
			}
			String name = file.getFileName().toString();
			boolean moduleLog = name.endsWith(".json") && file.getParent().getFileName().toString().equals("suite");
			if (name.equals("index.html") || name.equals("testng-results.xml") || name.endsWith(".zip")
					|| (name.startsWith("mosip-") && name.endsWith(".html")) || moduleLog) {
				groups.computeIfAbsent(reportGroup(file), ignored -> new ArrayList<>()).add(file);
			}
		}
		StringBuilder html = new StringBuilder("""
				<!doctype html>
				<html lang="en">
				<head>
				<meta charset="UTF-8">
				<meta name="viewport" content="width=device-width, initial-scale=1">
				<title>Conformance reports</title>
				<style>
				body { font-family: system-ui, sans-serif; color: #222; max-width: 800px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
				a { color: #0b5cad; }
				h1 { margin-bottom: .25rem; }
				h2 { font-size: 1.1rem; margin: 1.5rem 0 .25rem; }
				.plan { color: #666; font-size: .85rem; margin: 0; }
				.meta { color: #555; font-size: .9rem; }
				.status { font-weight: 600; }
				.PASSED { color: #1a7f37; } .FAILED { color: #c62828; } .RUNNING { color: #0b5cad; }
				ul { margin: .25rem 0; padding-left: 1.2rem; }
				.note { color: #666; font-size: .85rem; margin-top: 2rem; }
				</style>
				</head>
				<body>
				<h1>Conformance reports</h1>
				""");
		String statusClass = List.of("PASSED", "FAILED", "RUNNING").contains(status) ? status : "";
		html.append("<p class=\"meta\">Run <code>").append(escape(directory.getFileName().toString()))
				.append("</code> &middot; Status: <span class=\"status ").append(statusClass).append("\">")
				.append(escape(status)).append("</span></p>\n");
		if (groups.isEmpty()) {
			html.append("<p>").append("RUNNING".equals(status)
					? "No reports yet. Refresh after the run finishes."
					: "No reports were produced. Check the runner logs.").append("</p>\n");
		}
		for (Map.Entry<String, List<Path>> group : groups.entrySet()) {
			String key = group.getKey();
			int separator = key.lastIndexOf('/');
			String plan = separator >= 0 ? key.substring(0, separator) : "";
			String variant = separator >= 0 ? key.substring(separator + 1) : key;
			html.append("<h2>").append(escape(variant)).append("</h2>\n");
			if (!plan.isEmpty()) {
				html.append("<p class=\"plan\">").append(escape(plan)).append("</p>\n");
			}
			html.append("<ul>\n");
			for (Path file : group.getValue()) {
				String name = file.getFileName().toString();
				String relative = relativeName(file);
				String title;
				if (name.endsWith(".json")) {
					title = "Module log: " + name;
				} else if (name.equals("index.html")) {
					title = relative.contains("/testng/") ? "TestNG overview" : "Conformance suite overview";
				} else if (name.endsWith(".zip")) {
					title = "Suite export (" + name + ")";
				} else if (name.endsWith(".xml")) {
					title = "TestNG results";
				} else {
					title = "API test report (" + name + ")";
				}
				html.append("<li><a href=\"").append(href(file)).append("\">").append(escape(title)).append("</a></li>\n");
			}
			html.append("</ul>\n");
		}
		html.append("<p class=\"note\">Reports may contain credentials or private configuration. Keep access restricted.</p>\n")
				.append("</body></html>\n");
		Files.writeString(directory.resolve("index.html"), html.toString(), StandardCharsets.UTF_8);
	}

	private String reportGroup(Path file) {
		Path parent = directory.relativize(file).getParent();
		while (parent != null) {
			String name = parent.getFileName().toString();
			if (name.equals("testng") || name.equals("suite")) {
				Path group = parent.getParent();
				return group == null ? "Other reports" : group.toString().replace(File.separatorChar, '/');
			}
			parent = parent.getParent();
		}
		return "Other reports";
	}

	private String href(Path file) {
		return escape(Arrays.stream(relativeName(file).split("/"))
				.map(part -> URLEncoder.encode(part, StandardCharsets.UTF_8).replace("+", "%20"))
				.collect(Collectors.joining("/")));
	}

	/**
	 * Uploads every file, including linked assets and suite-provided ZIPs, beneath one run prefix.
	 * Publishes the root index last so a failed upload does not advertise an incomplete run.
	 * Failed uploads throw; the local directory is never deleted.
	 */
	public String upload(S3Adapter adapter, String bucket, String module) throws IOException {
		if (bucket == null || bucket.isBlank() || module == null || module.isBlank()) {
			throw new IOException("S3 account and module are required to upload conformance reports");
		}
		List<Path> files = new ArrayList<>(files());
		Path index = directory.resolve("index.html");
		if (!Files.isRegularFile(index)) {
			throw new IOException("The run index must exist before uploading reports");
		}
		files.remove(index);
		files.add(index);
		for (Path file : files) {
			if (!adapter.putObject(bucket, module, "conformance", directory.getFileName().toString(),
					relativeName(file), file.toFile())) {
				throw new IOException("S3 upload failed for conformance report " + relativeName(file));
			}
		}
		return "s3://" + bucket + "/" + module + "/conformance/" + directory.getFileName() + "/index.html";
	}

	private List<Path> files() throws IOException {
		try (Stream<Path> paths = Files.walk(directory)) {
			return paths.filter(Files::isRegularFile).sorted().toList();
		}
	}

	private String relativeName(Path file) {
		return directory.relativize(file).toString().replace(File.separatorChar, '/');
	}

	private static String escape(String text) {
		return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
				.replace("\"", "&quot;").replace("'", "&#39;");
	}
}
