package io.inji.testrig.apirig.mimoto.testscripts;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.testng.ITest;
import org.testng.ITestContext;
import org.testng.ITestResult;
import org.testng.Reporter;
import org.testng.SkipException;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;

import io.inji.testrig.apirig.mimoto.utils.MimotoConfigManager;
import io.inji.testrig.apirig.mimoto.utils.MimotoUtil;
import io.mosip.testrig.apirig.dto.OutputValidationDto;
import io.mosip.testrig.apirig.dto.TestCaseDTO;
import io.mosip.testrig.apirig.testrunner.BaseTestCase;
import io.mosip.testrig.apirig.testrunner.HealthChecker;
import io.mosip.testrig.apirig.utils.AdminTestException;
import io.mosip.testrig.apirig.utils.AuthenticationTestException;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.GlobalMethods;
import io.mosip.testrig.apirig.utils.OutputValidationUtil;
import io.mosip.testrig.apirig.utils.ReportUtil;
import io.mosip.testrig.apirig.utils.SecurityXSSException;
import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import io.restassured.response.Response;

public class PostWithFormDataBodyForPdfDownload extends MimotoUtil implements ITest {
	private static final Logger logger = Logger.getLogger(PostWithFormDataBodyForPdfDownload.class);
	protected String testCaseName = "";
	public Response response = null;
	public byte[] pdf=null;
	public String pdfAsText =null;
	
	@BeforeClass
	public static void setLogLevel() {
		if (MimotoConfigManager.IsDebugEnabled())
			logger.setLevel(Level.ALL);
		else
			logger.setLevel(Level.ERROR);
	}
	
	/**
	 * get current testcaseName
	 */
	@Override
	public String getTestName() {
		return testCaseName;
	}

	/**
	 * Data provider class provides test case list
	 * 
	 * @return object of data provider
	 */
	@DataProvider(name = "testcaselist")
	public Object[] getTestCaseList(ITestContext context) {
		String ymlFile = context.getCurrentXmlTest().getLocalParameters().get("ymlFile");
		logger.info("Started executing yml: "+ymlFile);
		return getYmlTestData(ymlFile);
	}
	

	/**
	 * Test method for OTP Generation execution
	 * 
	 * @param objTestParameters
	 * @param testScenario
	 * @param testcaseName
	 * @throws AuthenticationTestException
	 * @throws AdminTestException
	 */
	@Test(dataProvider = "testcaselist")
	public void test(TestCaseDTO testCaseDTO) throws AuthenticationTestException, AdminTestException, SecurityXSSException {		
		testCaseName = testCaseDTO.getTestCaseName();
		testCaseDTO = MimotoUtil.isTestCaseValidForTheExecution(testCaseDTO);
		testCaseDTO = MimotoUtil.changeContextURLByFlag(testCaseDTO);
		if (HealthChecker.signalTerminateExecution) {
			throw new SkipException(GlobalConstants.TARGET_ENV_HEALTH_CHECK_FAILED + HealthChecker.healthCheckFailureMapS);
		}
		
		if (testCaseDTO.getTestCaseName().contains("VID") || testCaseDTO.getTestCaseName().contains("Vid")) {
			if (!BaseTestCase.getSupportedIdTypesValueFromActuator().contains("VID")
					&& !BaseTestCase.getSupportedIdTypesValueFromActuator().contains("vid")) {
				throw new SkipException(GlobalConstants.VID_FEATURE_NOT_SUPPORTED);
			}
		}
		
		String inputJson = getJsonFromTemplate(testCaseDTO.getInput(), testCaseDTO.getInputTemplate());
		inputJson = MimotoUtil.inputstringKeyWordHandeler(inputJson, testCaseName);

		pdf = postWithFormDataBodyForPdfWithStateHeaderAndCookie(ApplnURI + testCaseDTO.getEndPoint(), inputJson);

		String outputTemplate = testCaseDTO.getOutputTemplate();
		if (outputTemplate != null && (outputTemplate.endsWith("/error") || outputTemplate.endsWith("/error2"))) {
			validateErrorResponse(testCaseDTO);
			return;
		}

		PDDocument pdfReader = null;
		pdfAsText = null;
		
		// Error bodies were already reported (boxed) by the download helper, so skip PDF parsing for them
		if (!downloadResponseReported) {
			try {
				pdfReader = Loader.loadPDF(pdf);
				if (pdfReader.getNumberOfPages() == 0) {
					throw new IOException("PDF has no pages");
				}
				PDFTextStripper stripper = new PDFTextStripper();
				stripper.setStartPage(1);
				stripper.setEndPage(1);
				pdfAsText = stripper.getText(pdfReader);
			} catch (IOException e) {
				Reporter.log("Exception : " + e.getMessage());
			} finally {
				if (pdfReader != null) {
					try {
						pdfReader.close();
					} catch (IOException e) {
						Reporter.log("Exception while closing PDF document : " + e.getMessage());
					}
				}
			}
		}
		 
		boolean responseHasErrors = downloadResponseReported && pdf != null
				&& OutputValidationUtil.doesResponseHasErrors(new String(pdf, StandardCharsets.UTF_8));
		if (responseHasErrors || pdfAsText == null) {
			Reporter.log("Not able to download issuer credential");
			throw new AdminTestException("Expected a credential PDF but received an error response");
		} else {
			validateCredentialPdf(testCaseDTO, inputJson);
			GlobalMethods.reportResponse(null, ApplnURI + testCaseDTO.getEndPoint(), pdfAsText);
		}
		
	}

	// Negative cases must return a JSON error body whose errorCode matches the expected output
	private void validateErrorResponse(TestCaseDTO testCaseDTO) throws AdminTestException {
		String responseBody = pdf == null ? "" : new String(pdf, StandardCharsets.UTF_8);
		if (!responseBody.trim().startsWith("{")) {
			throw new AdminTestException("Expected an error response but received a non-JSON response");
		}
		Map<String, List<OutputValidationDto>> ouputValid = OutputValidationUtil.doJsonOutputValidation(responseBody,
				getJsonFromTemplate(testCaseDTO.getOutput(), testCaseDTO.getOutputTemplate()), testCaseDTO,
				400);
		Reporter.log(ReportUtil.getOutputValidationReport(ouputValid));
		if (!OutputValidationUtil.publishOutputResult(ouputValid))
			throw new AdminTestException("Failed at output validation");
	}

	/**
	 * Validates credential-specific expectations for successful PDF downloads. The
	 * PDF proves that a credential was rendered, while issuer metadata identifies
	 * the exact format associated with the requested credential configuration.
	 */
	private void validateCredentialPdf(TestCaseDTO testCaseDTO, String inputJson) throws AdminTestException {
		String expectedOutput = getJsonFromTemplate(testCaseDTO.getOutput(), testCaseDTO.getOutputTemplate());
		JSONObject expected = new JSONObject(expectedOutput);
		String expectedDisplayName = expected.optString("credentialTypeDisplayName", "");
		String expectedClaimValue = expected.optString("credentialClaimValue", "");
		String expectedFormat = expected.optString("credentialFormat", "");

		if (expectedDisplayName.isBlank() && expectedClaimValue.isBlank() && expectedFormat.isBlank()) {
			return;
		}
		if (!expectedDisplayName.isBlank() && !pdfAsText.contains(expectedDisplayName)) {
			throw new AdminTestException("Downloaded credential PDF does not contain the expected credential type: "
					+ expectedDisplayName);
		}
		if (!expectedClaimValue.isBlank() && !pdfAsText.contains(expectedClaimValue)) {
			throw new AdminTestException("Downloaded credential PDF does not contain the expected credential claim: "
					+ expectedClaimValue);
		}
		if (!expectedFormat.isBlank()) {
			validateCredentialFormat(inputJson, expectedFormat);
		}
		Reporter.log("Validated downloaded credential type, claim and format: " + expectedDisplayName + " / "
				+ expectedClaimValue + " / " + expectedFormat);
	}

	private void validateCredentialFormat(String inputJson, String expectedFormat) throws AdminTestException {
		try {
			JSONObject request = new JSONObject(inputJson);
			String issuerId = request.optString("issuer", "");
			String credentialConfigurationId = request.optString("credential", "");
			if (issuerId.isBlank() || credentialConfigurationId.isBlank()) {
				throw new AdminTestException("Issuer and credential configuration are required for format validation");
			}

			String endpoint = "/v1/mimoto/issuers/" + issuerId + "/well-known-proxy";
			if ("true".equalsIgnoreCase(System.getenv("useOldContextURL"))) {
				endpoint = endpoint.replace("/v1/mimoto/", "/residentmobileapp/");
			}
			Response metadataResponse = RestAssured.given()
					.relaxedHTTPSValidation()
					.accept(ContentType.JSON)
					.get(ApplnURI + endpoint);
			if (metadataResponse.getStatusCode() < 200 || metadataResponse.getStatusCode() >= 300) {
				throw new AdminTestException("Unable to read issuer well-known metadata; HTTP status "
						+ metadataResponse.getStatusCode());
			}

			JSONObject configurations = new JSONObject(metadataResponse.asString())
					.optJSONObject("credential_configurations_supported");
			JSONObject configuration = configurations == null ? null
					: configurations.optJSONObject(credentialConfigurationId);
			if (configuration == null) {
				throw new AdminTestException("Credential configuration is missing from issuer well-known metadata: "
						+ credentialConfigurationId);
			}
			String actualFormat = configuration.optString("format", "");
			if (!expectedFormat.equals(actualFormat)) {
				throw new AdminTestException("Expected credential format " + expectedFormat + " but issuer metadata returned "
						+ actualFormat);
			}
		} catch (AdminTestException exception) {
			throw exception;
		} catch (Exception exception) {
			throw new AdminTestException("Unable to validate downloaded credential format: " + exception.getMessage());
		}
	}

	/**
	 * The method ser current test name to result
	 * 
	 * @param result
	 */
	@AfterMethod(alwaysRun = true)
	public void setResultTestName(ITestResult result) {
		result.setAttribute("TestCaseName", testCaseName);
	}	
}
