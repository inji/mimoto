package io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.testng.Reporter;

import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceModuleScenario;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformancePlanConfig;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceVariant;
import io.inji.testrig.apirig.mimoto.conformance.core.driver.ConformanceDriverOutcome;
import io.inji.testrig.apirig.mimoto.conformance.core.driver.ConformanceModuleDriver;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceSuiteClient;
import io.restassured.response.Response;

/**
 * Wallet under test, OID4VP: the suite plays the verifier, this plays the inji-web user. Opens the
 * verifier's request in mimoto, then shares, lets mimoto refuse, or rejects, as the module's {@link
 * WalletAction} says.
 */
public class Oid4vpWalletDriver implements ConformanceModuleDriver {
	private final ConformanceSuiteClient suite;
	private final MimotoWalletClient wallet;
	private final String credentialFormat;
	private final CredentialSelector selector;

	/**
	 * Creates a driver that acts as the wallet for the given suite client and credential format.
	 */
	public Oid4vpWalletDriver(ConformanceSuiteClient suite, MimotoWalletClient wallet, String credentialFormat) {
		this.suite = suite;
		this.wallet = wallet;
		this.credentialFormat = credentialFormat;
		this.selector = new CredentialSelector(credentialFormat);
	}

	/**
	 * Checks what can be checked before the suite is touched: every scenario's action must be a known
	 * WalletAction, and every variant must select and configure what the wallet needs. Static because
	 * it runs before any driver exists. A driver needs a logged-in wallet, which the plan check does
	 * not wait for.
	 */
	public static void validate(ConformancePlanConfig plan) {
		plan.moduleScenarios().forEach((moduleName, scenario) -> {
			try {
				WalletAction.fromPlan(scenario.action());
			} catch (IllegalStateException e) {
				throw new IllegalStateException("module " + moduleName + ": " + e.getMessage(), e);
			}
		});
		plan.variants().forEach(variant -> validateVariant(plan, variant));
	}

	private static void validateVariant(ConformancePlanConfig plan, ConformanceVariant variant) {
		JSONObject config = new JSONObject(variant.configuration(plan.suiteConfigTemplate()));
		JSONObject selection = new JSONObject(variant.selectionJson());
		requireSelection(selection, "vp_profile", plan, variant);
		requireSelection(selection, "credential_format", plan, variant);
		requireSelection(selection, "credential_type", plan, variant);
		requireSelection(selection, "client_id_prefix", plan, variant);
		requireSelection(selection, "request_method", plan, variant);
		requireSelection(selection, "response_mode", plan, variant);
		String credentialType = selection.getString("credential_type");
		String responseMode = selection.getString("response_mode");
		String clientIdPrefix = selection.getString("client_id_prefix");
		boolean directPost = "direct_post".equals(responseMode) || "direct_post.jwt".equals(responseMode);
		if ("custom".equals(credentialType) && (config.optJSONObject("client") == null || config.getJSONObject("client").optJSONObject("dcql") == null)) {
			throw invalid(plan, variant, "client.dcql is required for credential_type=custom");
		}
		if (directPost && !hasText(config.optJSONObject("server"), "authorization_endpoint")) {
			throw invalid(plan, variant, "server.authorization_endpoint is required for " + responseMode);
		}
		boolean requiresClientId = "decentralized_identifier".equals(clientIdPrefix) || "pre_registered".equals(clientIdPrefix)
				|| ("x509_san_dns".equals(clientIdPrefix) && !directPost);
		if (requiresClientId && !hasText(config.optJSONObject("client"), "client_id")) {
			throw invalid(plan, variant, "client.client_id is required for client_id_prefix=" + clientIdPrefix);
		}
	}

	private static void requireSelection(JSONObject selection, String field, ConformancePlanConfig plan, ConformanceVariant variant) {
		if (!hasText(selection, field)) {
			throw invalid(plan, variant, "selection." + field + " is required");
		}
	}

	private static boolean hasText(JSONObject object, String field) {
		return object != null && object.opt(field) instanceof String value && !value.isBlank();
	}

	private static IllegalStateException invalid(ConformancePlanConfig plan, ConformanceVariant variant, String detail) {
		return new IllegalStateException("Conformance plan " + plan.key() + ", variant " + variant.name() + ": " + detail);
	}

	/**
	 * Plays the wallet for one module once the suite is waiting for the tester.
	 */
	@Override
	public ConformanceDriverOutcome run(String testId, ConformanceModuleScenario scenario) {
		String authorizationRequestUrl = suite.awaitUrlToOpen(testId);
		if (authorizationRequestUrl == null) {
			return ConformanceDriverOutcome.unexpected("", "the suite exposed no authorization request URL");
		}
		Reporter.log("Authorization request URL: " + authorizationRequestUrl);

		ResponseLog responseLog = new ResponseLog();
		Response presentationResponse = wallet.startPresentation(authorizationRequestUrl);
		responseLog.add("POST .../presentations\nauthorizationRequestUrl: " + MimotoWalletClient.toOpenId4VpUrl(authorizationRequestUrl), presentationResponse);

		try {
			return switch (WalletAction.fromPlan(scenario.action())) {
				case PRESENT -> shareCredential(presentationResponse, responseLog);
				case REJECT_NO_MATCH -> presentationResponse.getStatusCode() == 200
						? rejectUnmatchedRequest(presentationResponse, responseLog)
						: ConformanceDriverOutcome.unexpected(responseLog.text(), "mimoto rejected the authorization request: HTTP "
								+ presentationResponse.getStatusCode() + " " + presentationResponse.asString());
				case REJECT_ON_REQUEST ->
						presentationResponse.getStatusCode() == 200 ? ConformanceDriverOutcome.unexpected(responseLog.text(), "mimoto accepted an authorization request the wallet must refuse: " + presentationResponse.asString()) : refusedOrUnexpected(presentationResponse, responseLog);
			};
		} catch (JSONException e) {
			// A wallet that answers with a body we can't read is the wallet's problem, not the rig's.
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "mimoto returned a response that could not be read: " + e.getMessage());
		}
	}

	/**
	 * Shares the matching credentials, then opens the verifier's redirect_uri. Unexpected if mimoto
	 * refuses the share, or if the verifier's callback fails.
	 */
	private ConformanceDriverOutcome shareCredential(Response presentationResponse, ResponseLog responseLog) {
		if (presentationResponse.getStatusCode() != 200) {
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "mimoto rejected the authorization request: HTTP " + presentationResponse.getStatusCode() + " " + presentationResponse.asString());
		}
		String presentationId = presentationId(presentationResponse);
		Response matchingResponse = wallet.getCredentialsMatchingRequest(presentationId);
		responseLog.add("GET .../presentations/" + presentationId + "/credentials", matchingResponse);
		if (matchingResponse.getStatusCode() != 200) {
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "fetching matching credentials failed: HTTP " + matchingResponse.getStatusCode() + " " + matchingResponse.asString());
		}
		JSONArray selections = selector.selectionsToShare(new JSONObject(matchingResponse.asString()));
		if (selections.isEmpty()) {
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "no selection of " + credentialFormat
					+ " credentials satisfies the DCQL query: " + matchingResponse.asString());
		}
		Response shareResponse = wallet.shareCredentials(presentationId, selections);
		responseLog.add("PATCH .../presentations/" + presentationId + " (share credentials)", shareResponse);
		JSONObject shareBody = shareResponse.asString().trim().startsWith("{") ? new JSONObject(shareResponse.asString()) : new JSONObject();
		if (shareResponse.getStatusCode() != 200 || !"success".equalsIgnoreCase(shareBody.optString("status"))) {
			// Usually the verifier rejected the presentation; the suite log has the reason.
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "sharing the presentation did not succeed: HTTP " + shareResponse.getStatusCode() + " " + shareResponse.asString());
		}
		// Open the verifier's redirect_uri now, as a browser would, so the suite receives the callback.
		String redirectUri = shareBody.optString("redirectUri", null);
		if (redirectUri != null && !redirectUri.isBlank()) {
			Reporter.log("Opening verifier redirect_uri " + redirectUri);
			try {
				suite.followRedirectUri(redirectUri);
			} catch (Exception e) {
				Reporter.log("Wallet responses before the verifier callback failed\n" + responseLog.text());
				throw e;
			}
		}
		return ConformanceDriverOutcome.completed(responseLog.text());
	}

	/**
	 * mimoto refuses a request it cannot act on with a 4xx carrying an errorCode. Anything else (a
	 * 5xx, or a 4xx without that body) is a product failure, not a valid wallet refusal.
	 */
	private ConformanceDriverOutcome refusedOrUnexpected(Response presentationResponse, ResponseLog responseLog) {
		int status = presentationResponse.getStatusCode();
		String body = presentationResponse.asString().trim();
		String errorCode = body.startsWith("{") ? new JSONObject(body).optString("errorCode") : "";
		boolean validRefusal = status >= 400 && status < 500 && !errorCode.isBlank() && !"wallet_locked".equals(errorCode);
		return validRefusal ? ConformanceDriverOutcome.refused(responseLog.text()) : ConformanceDriverOutcome.unexpected(responseLog.text(), "mimoto did not refuse the authorization request with a valid error: HTTP " + status + " " + body);
	}

	/**
	 * Fetches matching credentials and requires the DCQL query to be unsatisfiable, then trusts
	 * the verifier if needed and sends a rejection PATCH. Matching errors, a satisfiable query,
	 * or a failed rejection are product problems, not acceptable refusal evidence.
	 */
	private ConformanceDriverOutcome rejectUnmatchedRequest(Response presentationResponse, ResponseLog responseLog) {
		String presentationId = presentationId(presentationResponse);
		Response matchingResponse = wallet.getCredentialsMatchingRequest(presentationId);
		responseLog.add("GET .../presentations/" + presentationId + "/credentials", matchingResponse);
		if (matchingResponse.getStatusCode() != 200) {
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "fetching matching credentials failed: HTTP " + matchingResponse.getStatusCode() + " " + matchingResponse.asString());
		}
		JSONObject matchingCredentials = new JSONObject(matchingResponse.asString());
		if (selector.canSatisfy(matchingCredentials)) {
			// The wallet should have found the request unsatisfiable. Rejecting anyway would hide
			// that from the suite.
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "mimoto found a way to satisfy a request nothing in the wallet satisfies: " + matchingResponse.asString());
		}
		// inji-web asks the user to trust an unknown verifier before anything else, and mimoto
		// refuses to reject a request from a verifier the wallet does not trust.
		JSONObject verifier = new JSONObject(presentationResponse.asString()).optJSONObject("verifier");
		if (verifier != null && !verifier.optBoolean("trusted", true) && verifier.has("id")) {
			Response trust = wallet.trustVerifier(verifier.getString("id"));
			responseLog.add("POST .../trusted-verifiers (user trusted the verifier)", trust);
			if (trust.getStatusCode() < 200 || trust.getStatusCode() >= 300) {
				return ConformanceDriverOutcome.unexpected(responseLog.text(), "trusting the verifier failed: HTTP " + trust.getStatusCode() + " " + trust.asString());
			}
		}
		Response rejection = wallet.rejectRequest(presentationId);
		responseLog.add("PATCH .../presentations/" + presentationId + " (reject unmatched request)", rejection);
		if (rejection.getStatusCode() != 200) {
			return ConformanceDriverOutcome.unexpected(responseLog.text(), "rejecting the authorization request failed: HTTP " + rejection.getStatusCode() + " " + rejection.asString());
		}
		return ConformanceDriverOutcome.refused(responseLog.text());
	}

	/**
	 * Reads the presentation id that mimoto returned when the request was started.
	 */
	private String presentationId(Response presentationResponse) {
		return new JSONObject(presentationResponse.asString()).getString("presentationId");
	}

	/**
	 * The product's responses so far, in the form the suite's screenshot placeholder shows.
	 */
	private static final class ResponseLog {
		private final StringBuilder text = new StringBuilder();

		void add(String request, Response response) {
			text.append(request).append("\nHTTP ").append(response.getStatusCode()).append("\n").append(response.asString()).append("\n\n");
		}

		String text() {
			return text.toString();
		}
	}
}
