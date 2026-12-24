package io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet;

import java.util.function.BiFunction;

import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

import io.mosip.testrig.apirig.utils.AdminTestUtil;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.GlobalMethods;
import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;

/**
 * The mimoto calls inji-web makes for a presentation, on behalf of a logged-in session with an
 * unlocked wallet (unlocking puts the wallet key in the session, which mimoto signs the
 * presentation with).
 */
public class MimotoWalletClient {
	private static final Logger logger = Logger.getLogger(MimotoWalletClient.class);
	private static final String SESSION_COOKIE = "SESSION";

	private final String mimotoBaseUrl;
	private final String sessionCookie;
	private final String walletId;
	private final BiFunction<String, String, String> xsrfFetcher;

	/**
	 * @param xsrfFetcher takes a session cookie name and value, and returns the XSRF-TOKEN mimoto
	 *                    issued for that session
	 */
	public MimotoWalletClient(String mimotoBaseUrl, String sessionCookie, String walletId, BiFunction<String, String, String> xsrfFetcher) {
		this.mimotoBaseUrl = mimotoBaseUrl;
		this.sessionCookie = sessionCookie;
		this.walletId = walletId;
		this.xsrfFetcher = xsrfFetcher;
	}

	/**
	 * inji-web's /authorize page forwards its query string as {@code "openid4vp://authorize" +
	 * search}.
	 */
	public static String toOpenId4VpUrl(String authorizationRequestUrl) {
		int queryStart = authorizationRequestUrl.indexOf('?');
		return "openid4vp://authorize" + (queryStart >= 0 ? authorizationRequestUrl.substring(queryStart) : "");
	}

	/**
	 * Returns a request that carries the session cookie and the XSRF token, which mimoto requires on
	 * every call. Throws if no XSRF token can be fetched.
	 */
	private RequestSpecification newSessionRequest() {
		String xsrfToken = xsrfFetcher.apply(SESSION_COOKIE, sessionCookie);
		if (xsrfToken == null || xsrfToken.isBlank()) {
			throw new IllegalStateException("Unable to fetch an XSRF-TOKEN from mimoto");
		}
		return RestAssured.given().relaxedHTTPSValidation().contentType(ContentType.JSON).accept(ContentType.JSON).cookie(SESSION_COOKIE, sessionCookie).cookie(GlobalConstants.XSRF_TOKEN, xsrfToken).header(AdminTestUtil.XSRF_HEADERNAME, xsrfToken);
	}

	private String walletUrl() {
		return mimotoBaseUrl + "/v1/mimoto/wallets/" + walletId;
	}

	/**
	 * Starts a presentation for the authorization request. mimoto returns a presentation id, which the
	 * later calls for this presentation use.
	 */
	public Response startPresentation(String authorizationRequestUrl) {
		String body = new JSONObject().put("authorizationRequestUrl", toOpenId4VpUrl(authorizationRequestUrl)).toString();
		return sendRequest("POST", walletUrl() + "/presentations", body);
	}

	/**
	 * How many credentials the wallet holds.
	 *
	 * @throws IllegalStateException when mimoto can't list them
	 */
	public int countCredentials() {
		Response response = sendRequest("GET", walletUrl() + "/credentials", null);
		if (response.getStatusCode() != 200) {
			throw new IllegalStateException("mimoto returned HTTP " + response.getStatusCode() + " " + response.asString());
		}
		String body = response.asString().trim();
		return body.startsWith("[") ? new JSONArray(body).length() : 0;
	}

	/**
	 * Fetches the credentials that match the presentation request.
	 */
	public Response getCredentialsMatchingRequest(String presentationId) {
		return sendRequest("GET", walletUrl() + "/presentations/" + presentationId + "/credentials", null);
	}

	/**
	 * Shares the selected credentials for the presentation request.
	 */
	public Response shareCredentials(String presentationId, JSONArray selections) {
		String body = new JSONObject().put("selectedCredentials", selections).toString();
		return sendRequest("PATCH", walletUrl() + "/presentations/" + presentationId, body);
	}

	/**
	 * The user presses Trust on inji-web's "trust this verifier" prompt. mimoto refuses to reject a
	 * request from a verifier the wallet does not trust, so the prompt comes first.
	 */
	public Response trustVerifier(String verifierId) {
		String body = new JSONObject().put("verifierId", verifierId).toString();
		return sendRequest("POST", walletUrl() + "/trusted-verifiers", body);
	}

	/**
	 * The user presses Reject.
	 */
	public Response rejectRequest(String presentationId) {
		String body = new JSONObject().put("errorCode", "access_denied").put("errorMessage", "User denied authorization to share credentials").toString();
		return sendRequest("PATCH", walletUrl() + "/presentations/" + presentationId, body);
	}

	/**
	 * Sends one request with the session headers, logs it, and returns the response. A null body
	 * sends no body.
	 */
	private Response sendRequest(String method, String url, String body) {
		RequestSpecification request = newSessionRequest();
		if (body != null) {
			request = request.body(body);
		}
		GlobalMethods.reportRequest("SESSION, XSRF-TOKEN", body == null ? "" : body, url);
		Response response = switch (method) {
			case "POST" -> request.post(url);
			case "PATCH" -> request.patch(url);
			default -> request.get(url);
		};
		String reportedHeaders = response.getHeaders().asList().stream()
				.filter(h -> !"Set-Cookie".equalsIgnoreCase(h.getName())).toList().toString();
		GlobalMethods.reportResponse(reportedHeaders, url, response);
		logger.info(method + " " + url + " -> " + response.getStatusCode());
		return response;
	}
}
