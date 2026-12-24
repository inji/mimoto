package io.inji.testrig.apirig.mimoto.conformance.core.suite;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.LongFunction;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import org.apache.http.impl.client.DefaultHttpClient;
import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

import io.inji.testrig.apirig.mimoto.conformance.core.Sleep;
import io.restassured.RestAssured;
import io.restassured.config.RestAssuredConfig;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import io.restassured.specification.SpecificationQuerier;

/**
 * Client for the REST API of the OpenID Foundation conformance suite. The suite's source is at
 * gitlab.com/openid/conformance-suite.
 */
public class ConformanceSuiteClient {
	private static final Logger logger = Logger.getLogger(ConformanceSuiteClient.class);

	/**
	 * Matches the POST URL in the suite's templates/implicitCallback.html (the xhr.open call).
	 */
	private static final Pattern IMPLICIT_SUBMIT_URL = Pattern.compile("xhr\\.open\\(\\s*'POST'\\s*,\\s*[\"']([^\"']+)[\"']");

	private static final int LONG_POLL_MS = 30000;
	private static final int MAX_ATTEMPTS = 5;
	private static final int URL_POLL_ATTEMPTS = 10;

	private final String baseUrl;
	private final String apiToken;
	private final boolean allowUntrustedTls;

	/**
	 * Creates a client for the suite at baseUrl. A trailing slash is removed. apiToken may be null
	 * when the suite runs without login.
	 */
	public ConformanceSuiteClient(String baseUrl, String apiToken, boolean allowUntrustedTls) {
		this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
		this.apiToken = apiToken;
		this.allowUntrustedTls = allowUntrustedTls;
	}

	/**
	 * Retries transport failures and HTTP 502, 503 and 504 responses, which a proxy in front of the
	 * suite can return transiently. RestAssured rethrows IOExceptions (for example
	 * SSLHandshakeException) without declaring them, so this catches Exception and checks the cause.
	 */
	private static Response sendWithRetry(Supplier<Response> request) {
		return sendWithRetry(ignored -> request.get(), () -> Long.MAX_VALUE);
	}

	private static Response sendWithRetry(LongFunction<Response> request, LongSupplier remainingMillis) {
		RuntimeException lastFailure = null;
		for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
			long remaining = remainingMillis.getAsLong();
			try {
				Response response = request.apply(remaining);
				int code = response.getStatusCode();
				if ((code != 502 && code != 503 && code != 504) || attempt == MAX_ATTEMPTS) {
					return response;
				}
				logger.warn("Suite returned HTTP " + code + " (attempt " + attempt + "), retrying");
			} catch (Exception e) {
				RuntimeException wrapped = e instanceof RuntimeException r ? r : new IllegalStateException(e.toString(), e);
				if (!isTransportFailure(e) || attempt == MAX_ATTEMPTS) {
					throw wrapped;
				}
				lastFailure = wrapped;
				logger.warn("Suite call failed (attempt " + attempt + "): " + e + ", retrying");
			}
			Sleep.millis(Math.min(2000L * attempt, remainingMillis.getAsLong()));
		}
		throw lastFailure != null ? lastFailure : new IllegalStateException("Suite call failed");
	}

	private static boolean isTransportFailure(Throwable e) {
		for (Throwable t = e; t != null; t = t.getCause()) {
			if (t instanceof IOException) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Throws, with the label and the response body, when the status code is not the expected one.
	 */
	private static void requireStatus(Response response, int expected, String label) {
		if (response.getStatusCode() != expected) {
			throw new IllegalStateException(label + " failed - HTTP " + response.getStatusCode() + " " + response.asString());
		}
	}

	/**
	 * Returns the status, but throws if the module was INTERRUPTED and the caller did not ask to wait
	 * for that state. An unrequested interrupt means someone stopped the module.
	 */
	private static ConformanceModuleStatus failIfUnrequestedInterrupt(String testId, ConformanceModuleStatus status, Set<ConformanceModuleStatus> requestedStates) {
		if (status == ConformanceModuleStatus.INTERRUPTED && !requestedStates.contains(status)) {
			throw new IllegalStateException("Test " + testId + " was INTERRUPTED");
		}
		return status;
	}

	/**
	 * Extracts the zip into targetFolder. An entry whose path would land outside targetFolder (a
	 * "zip slip") is rejected.
	 */
	private static void unzip(Path zip, Path targetFolder) throws IOException {
		Path target = targetFolder.toAbsolutePath().normalize();
		Files.createDirectories(target);
		try (ZipInputStream in = new ZipInputStream(Files.newInputStream(zip))) {
			for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
				Path out = target.resolve(entry.getName()).normalize();
				if (!out.startsWith(target)) {
					throw new IOException("Unsafe path in export zip: " + entry.getName());
				}
				if (entry.isDirectory()) {
					Files.createDirectories(out);
				} else {
					Files.createDirectories(out.getParent());
					Files.copy(in, out, StandardCopyOption.REPLACE_EXISTING);
				}
			}
		}
	}

	/**
	 * Returns the suite base URL without a trailing slash.
	 */
	public String baseUrl() {
		return baseUrl;
	}

	/**
	 * Certificates are verified unless conformance.allowUntrustedTls is true (for a local suite).
	 */
	private RequestSpecification newRequest() {
		RequestSpecification spec = RestAssured.given();
		return allowUntrustedTls ? spec.relaxedHTTPSValidation() : spec;
	}

	/**
	 * Returns a request that sends the bearer token, when one is configured.
	 */
	private RequestSpecification newAuthorizedRequest() {
		RequestSpecification spec = newRequest().urlEncodingEnabled(true);
		if (apiToken != null && !apiToken.isBlank()) {
			spec = spec.header("Authorization", "Bearer " + apiToken);
		}
		return spec;
	}

	/**
	 * Creates a plan in the suite with the given name, variant and configuration.
	 */
	public SuitePlan createPlan(String planName, String variantJson, String configJson) {
		RequestSpecification planSpec = newAuthorizedRequest().contentType(ContentType.JSON).queryParam("planName", planName).body(configJson);
		if (variantJson != null && !variantJson.isBlank()) {
			planSpec = planSpec.queryParam("variant", variantJson);
		}
		final RequestSpecification request = planSpec;
		Response response = sendWithRetry(() -> request.post(baseUrl + "/api/plan"));
		requireStatus(response, 201, "createPlan(" + planName + ")");
		JSONObject body = new JSONObject(response.asString());
		List<ConformancePlanModule> modules = new ArrayList<>();
		JSONArray modulesJson = body.optJSONArray("modules");
		if (modulesJson != null) {
			for (int i = 0; i < modulesJson.length(); i++) {
				JSONObject moduleJson = modulesJson.getJSONObject(i);
				modules.add(new ConformancePlanModule(moduleJson.getString("testModule"), moduleJson.optJSONObject("variant")));
			}
		}
		return new SuitePlan(body.getString("id"), modules);
	}

	/**
	 * Creates, and so starts, a module of the plan. Returns the test id.
	 */
	public String startModule(String planId, ConformancePlanModule module) {
		RequestSpecification moduleSpec = newAuthorizedRequest().contentType(ContentType.JSON).
				queryParam("test", module.moduleName())
				.queryParam("plan", planId);
		if (module.variant() != null && !module.variant().isEmpty()) {
			moduleSpec = moduleSpec.queryParam("variant", module.variant().toString());
		}
		// Retries are off for this POST. If the first attempt reached the suite but its response was
		// lost, a retry would start a second module.
		RestAssuredConfig config = SpecificationQuerier.query(moduleSpec).getConfig();
		moduleSpec.config(config.httpClient(config.getHttpClientConfig().httpClientFactory(() -> {
			DefaultHttpClient client = new DefaultHttpClient();
			client.setHttpRequestRetryHandler((exception, executionCount, context) -> false);
			return client;
		})));
		Response response;
		try {
			response = moduleSpec.post(baseUrl + "/api/runner");
		} catch (Exception e) {
			throw e instanceof RuntimeException runtime ? runtime : new IllegalStateException(e.toString(), e);
		}
		requireStatus(response, 201, "startModule(" + module.moduleName() + ")");
		return new JSONObject(response.asString()).getString("id");
	}

	/**
	 * Long-polls until the module reaches one of {@code states}, or until the timeout passes. Throws
	 * if the module is INTERRUPTED and INTERRUPTED was not one of the requested states.
	 */
	public ConformanceModuleStatus waitForState(String testId, Set<ConformanceModuleStatus> states, long timeoutSeconds) {
		Set<ConformanceModuleStatus> stopStates = new LinkedHashSet<>(states);
		stopStates.add(ConformanceModuleStatus.INTERRUPTED);
		String stopStatesParam = stopStates.stream().map(Enum::name).collect(Collectors.joining(","));
		long deadline = System.currentTimeMillis() + timeoutSeconds * 1000L;
		LongSupplier remainingMillis = () -> {
			long remaining = deadline - System.currentTimeMillis();
			if (remaining <= 0) {
				throw new IllegalStateException("Timed out waiting for test " + testId + " to reach " + states);
			}
			return remaining;
		};
		while (true) {
			Response response = sendWithRetry(remaining -> newAuthorizedRequest()
					.queryParam("states", stopStatesParam)
					.queryParam("timeoutMs", Math.min(remaining, LONG_POLL_MS))
					.get(baseUrl + "/api/runner/" + testId + "/wait-state"), remainingMillis);
			if (response.getStatusCode() == 404) {
				// The runner entry is gone once a module finishes or the server restarts.
				ConformanceModuleStatus status = getModuleStatus(testId);
				if (stopStates.contains(status) && status.hasEnded()) {
					return failIfUnrequestedInterrupt(testId, status, states);
				}
				throw new IllegalStateException("Test " + testId + " no longer running, persisted status " + status);
			}
			requireStatus(response, 200, "waitForState(" + testId + ")");
			JSONObject body = new JSONObject(response.asString());
			if (body.optBoolean("timeout", false) || !body.has("state")) {
				continue;
			}
			return failIfUnrequestedInterrupt(testId, ConformanceModuleStatus.fromSuite(body.getString("state")), states);
		}
	}

	/**
	 * Returns the current status of the module with the given test id.
	 */
	public ConformanceModuleStatus getModuleStatus(String testId) {
		String status = getModuleInfo(testId).optString("status");
		if (status.isBlank()) {
			throw new IllegalStateException("No status in suite response for test " + testId);
		}
		return ConformanceModuleStatus.fromSuite(status);
	}

	/**
	 * Returns the result of the module with the given test id, or UNKNOWN if no result is available.
	 */
	public ConformanceModuleResult getModuleResult(String testId) {
		String result = getModuleInfo(testId).optString("result");
		return result.isBlank() ? ConformanceModuleResult.UNKNOWN : ConformanceModuleResult.fromSuite(result);
	}

	/**
	 * {@code GET /api/info/{id}}: {@code status} and {@code result}.
	 */
	private JSONObject getModuleInfo(String testId) {
		Response response = sendWithRetry(() -> newAuthorizedRequest().get(baseUrl + "/api/info/" + testId));
		requireStatus(response, 200, "getModuleInfo(" + testId + ")");
		return new JSONObject(response.asString());
	}

	/**
	 * Returns the browser section of the module's runner entry, which lists the URLs the suite asks
	 * the tester to open.
	 */
	private JSONObject getBrowserInfo(String testId) {
		Response response = sendWithRetry(() -> newAuthorizedRequest().get(baseUrl + "/api/runner/" + testId));
		requireStatus(response, 200, "getRunner(" + testId + ")");
		JSONObject browser = new JSONObject(response.asString()).optJSONObject("browser");
		return browser != null ? browser : new JSONObject();
	}

	/**
	 * Waits for the URL the suite asks the tester to open. Null when the module shows none, or when
	 * it already asks for a screenshot instead.
	 */
	public String awaitUrlToOpen(String testId) {
		for (int i = 0; i < URL_POLL_ATTEMPTS; i++) {
			JSONObject browser = getBrowserInfo(testId);
			for (String key : new String[]{"urls", "visited"}) {
				JSONArray urls = browser.optJSONArray(key);
				if (urls != null && !urls.isEmpty()) {
					return urls.getString(0);
				}
			}
			if (!getPendingScreenshotPlaceholders(testId).isEmpty()) {
				return null;
			}
			Sleep.millis(1000);
		}
		return null;
	}

	/**
	 * Returns the log entries of the module with the given test id.
	 */
	public JSONArray getModuleLog(String testId) {
		Response response = sendWithRetry(() -> newAuthorizedRequest().get(baseUrl + "/api/log/" + testId));
		requireStatus(response, 200, "getModuleLog(" + testId + ")");
		return new JSONArray(response.asString());
	}

	/**
	 * Ids of the screenshot uploads the module is still waiting for. A screenshot placeholder is a
	 * log entry with an 'upload' id that has no image yet.
	 */
	public List<String> getPendingScreenshotPlaceholders(String testId) {
		List<String> pending = new ArrayList<>();
		JSONArray log = getModuleLog(testId);
		for (int i = 0; i < log.length(); i++) {
			JSONObject entry = log.getJSONObject(i);
			if (entry.has("upload") && !entry.has("img")) {
				pending.add(entry.getString("upload"));
			}
		}
		return pending;
	}

	/**
	 * Returns the failure messages found in the module's log.
	 */
	public List<String> getFailureMessages(String testId) {
		List<String> failures = new ArrayList<>();
		JSONArray log = getModuleLog(testId);
		for (int i = 0; i < log.length(); i++) {
			JSONObject entry = log.getJSONObject(i);
			// Log entry results use a different vocabulary from module results (FAILURE here, where
			// module results say FAILED), so this compares against FAILURE.
			if ("FAILURE".equals(entry.optString("result"))) {
				failures.add("[" + entry.optString("src") + "] " + entry.optString("msg"));
			}
		}
		return failures;
	}

	/**
	 * Uploads a screenshot for the module, to the image slot named by placeholder.
	 */
	public void uploadScreenshot(String testId, String placeholder, String dataUri) {
		Response response = sendWithRetry(() -> newAuthorizedRequest().contentType(ContentType.TEXT).body(dataUri).post(baseUrl + "/api/log/" + testId + "/images/" + placeholder));
		requireStatus(response, 200, "uploadScreenshot(" + testId + "," + placeholder + ")");
	}

	/**
	 * Does what the suite's callback page does in a browser: loads the verifier's redirect_uri,
	 * then posts its URL fragment (with the leading '#') to the page's implicit_submit endpoint.
	 */
	public void followRedirectUri(String redirectUri) {
		int hash = redirectUri.indexOf('#');
		String fragment = hash >= 0 ? redirectUri.substring(hash) : "";
		String pageUrl = hash >= 0 ? redirectUri.substring(0, hash) : redirectUri;

		Response pageResponse = sendWithRetry(() -> newRequest().urlEncodingEnabled(false).get(pageUrl));
		requireStatus(pageResponse, 200, "GET redirect_uri " + pageUrl);
		Matcher matcher = IMPLICIT_SUBMIT_URL.matcher(pageResponse.asString());
		if (!matcher.find()) {
			throw new IllegalStateException("implicit submit URL not found in callback page " + pageUrl);
		}
		// Thymeleaf escapes '/' as '\/' inside the page's script.
		String submitUrl = matcher.group(1).replace("\\/", "/");
		Response submitResponse = sendWithRetry(() -> newRequest().contentType("text/plain").body(fragment).post(submitUrl));
		if (submitResponse.getStatusCode() < 200 || submitResponse.getStatusCode() >= 300) {
			throw new IllegalStateException("POST " + submitUrl + " failed - HTTP " + submitResponse.getStatusCode() + " " + submitResponse.asString());
		}
	}

	/**
	 * Downloads the suite's own HTML report for the plan into {@code folder}: the signed zip
	 * exactly as the suite sends it, and the same files unpacked under {@code folder/html}.
	 *
	 * @return the unpacked {@code index.html}, or null on failure
	 */
	public File exportPlanAsHtml(String planId, File folder) {
		try {
			Response response = sendWithRetry(() -> newAuthorizedRequest().get(baseUrl + "/api/plan/exporthtml/" + planId));
			requireStatus(response, 200, "exportPlanAsHtml(" + planId + ")");
			Files.createDirectories(folder.toPath());
			Path zip = folder.toPath().resolve("plan-" + planId + ".zip");
			Files.write(zip, response.asByteArray());
			Path htmlFolder = folder.toPath().resolve("html");
			unzip(zip, htmlFolder);
			return htmlFolder.resolve("index.html").toFile();
		} catch (IOException | RuntimeException e) {
			logger.error("Unable to export plan " + planId + ": " + e.getMessage());
			return null;
		}
	}
}
