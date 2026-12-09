package io.inji.testrig.apirig.mimoto.testscripts;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.json.JSONArray;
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

import io.inji.testrig.apirig.mimoto.utils.MimotoConfigManager;
import io.inji.testrig.apirig.mimoto.utils.MimotoUtil;
import io.mosip.testrig.apirig.dto.OutputValidationDto;
import io.mosip.testrig.apirig.dto.TestCaseDTO;
import io.mosip.testrig.apirig.testrunner.BaseTestCase;
import io.mosip.testrig.apirig.testrunner.HealthChecker;
import io.mosip.testrig.apirig.utils.AdminTestException;
import io.mosip.testrig.apirig.utils.AdminTestUtil;
import io.mosip.testrig.apirig.utils.AuthenticationTestException;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.OutputValidationUtil;
import io.mosip.testrig.apirig.utils.ReportUtil;
import io.mosip.testrig.apirig.utils.SecurityXSSException;
import io.restassured.response.Response;

public class GetWithParam extends MimotoUtil implements ITest {
	private static final Logger logger = Logger.getLogger(GetWithParam.class);
	protected String testCaseName = "";
	public Response response = null;
	public boolean sendEsignetToken = false;
	public boolean auditLogCheck = false;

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
		sendEsignetToken = context.getCurrentXmlTest().getLocalParameters().containsKey("sendEsignetToken");
		logger.info("Started executing yml: " + ymlFile);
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
			throw new SkipException(
					GlobalConstants.TARGET_ENV_HEALTH_CHECK_FAILED + HealthChecker.healthCheckFailureMapS);
		}

		if (testCaseDTO.getTestCaseName().contains("VID") || testCaseDTO.getTestCaseName().contains("Vid")) {
			if (!BaseTestCase.getSupportedIdTypesValueFromActuator().contains("VID")
					&& !BaseTestCase.getSupportedIdTypesValueFromActuator().contains("vid")) {
				throw new SkipException(GlobalConstants.VID_FEATURE_NOT_SUPPORTED);
			}
		}
		auditLogCheck = testCaseDTO.isAuditLogCheck();
		String[] templateFields = testCaseDTO.getTemplateFields();

		if (testCaseDTO.getInputTemplate().contains(GlobalConstants.$PRIMARYLANG$))
			testCaseDTO.setInputTemplate(testCaseDTO.getInputTemplate().replace(GlobalConstants.$PRIMARYLANG$,
					BaseTestCase.languageList.get(0)));
		if (testCaseDTO.getOutputTemplate().contains(GlobalConstants.$PRIMARYLANG$))
			testCaseDTO.setOutputTemplate(testCaseDTO.getOutputTemplate().replace(GlobalConstants.$PRIMARYLANG$,
					BaseTestCase.languageList.get(0)));
		if (testCaseDTO.getInput().contains(GlobalConstants.$PRIMARYLANG$))
			testCaseDTO.setInput(
					testCaseDTO.getInput().replace(GlobalConstants.$PRIMARYLANG$, BaseTestCase.languageList.get(0)));
		if (testCaseDTO.getOutput().contains(GlobalConstants.$PRIMARYLANG$))
			testCaseDTO.setOutput(
					testCaseDTO.getOutput().replace(GlobalConstants.$PRIMARYLANG$, BaseTestCase.languageList.get(0)));

		if (testCaseDTO.getTemplateFields() != null && templateFields.length > 0) {
			ArrayList<JSONObject> inputtestCases = AdminTestUtil.getInputTestCase(testCaseDTO);
			ArrayList<JSONObject> outputtestcase = AdminTestUtil.getOutputTestCase(testCaseDTO);
			for (int i = 0; i < languageList.size(); i++) {
				response = getWithPathParamAndCookie(ApplnURI + testCaseDTO.getEndPoint(),
						getJsonFromTemplate(inputtestCases.get(i).toString(), testCaseDTO.getInputTemplate()),
						COOKIENAME, testCaseDTO.getRole(), testCaseDTO.getTestCaseName());

				Map<String, List<OutputValidationDto>> ouputValid = OutputValidationUtil.doJsonOutputValidation(
						response.asString(),
						getJsonFromTemplate(outputtestcase.get(i).toString(), testCaseDTO.getOutputTemplate()),
						testCaseDTO, response.getStatusCode());
				Reporter.log(ReportUtil.getOutputValidationReport(ouputValid));

				if (!OutputValidationUtil.publishOutputResult(ouputValid))
					throw new AdminTestException("Failed at output validation");
			}
		}

		else {
			String inputJson = getJsonFromTemplate(testCaseDTO.getInput(), testCaseDTO.getInputTemplate());

			inputJson = MimotoUtil.inputstringKeyWordHandeler(inputJson, testCaseName);
			
			String outputJson = getJsonFromTemplate(testCaseDTO.getOutput(), testCaseDTO.getOutputTemplate());
			outputJson = MimotoUtil.inputstringKeyWordHandeler(outputJson, testCaseName);

			String endpoint = testCaseDTO.getEndPoint();
			if (testCaseDTO.getEndPoint().contains("$MOCKISSUERWELLKNOWNURL$")) {
				// Resolve the external mock-issuer URL from the environment under test.
				endpoint = endpoint.replace("$MOCKISSUERWELLKNOWNURL$",
						MimotoUtil.getMockIssuerWellknownUrl());
			}
			boolean absoluteEndpoint = endpoint.startsWith("http://") || endpoint.startsWith("https://");

			if (testCaseName.contains("ESignet_")) {
				if (absoluteEndpoint) {
					response = getWithPathParamAndCookie(endpoint, inputJson, auditLogCheck,
							COOKIENAME, testCaseDTO.getRole(), testCaseDTO.getTestCaseName(), sendEsignetToken);
				} else {
					if (MimotoConfigManager.isInServiceNotDeployedList(GlobalConstants.ESIGNET))
						throw new SkipException("esignet is not deployed hence skipping the testcase");

					String tempUrl = ApplnURI;
					if (endpoint.startsWith("$SUNBIRDBASEURL$") && testCaseName.contains("SunBirdR")) {
						if (MimotoConfigManager.isInServiceNotDeployedList("sunbirdrc"))
							throw new SkipException(GlobalConstants.SERVICE_NOT_DEPLOYED_MESSAGE);
						if (MimotoConfigManager.getSunbirdBaseURL() != null
								&& !MimotoConfigManager.getSunbirdBaseURL().isBlank())
							tempUrl = MimotoConfigManager.getSunbirdBaseURL();
						endpoint = endpoint.replace("$SUNBIRDBASEURL$", "");
					}

					response = getWithPathParamAndCookie(tempUrl + endpoint, inputJson, auditLogCheck,
							COOKIENAME, testCaseDTO.getRole(), testCaseDTO.getTestCaseName(), sendEsignetToken);
				}
			} else {
				response = getWithPathParamAndCookie((absoluteEndpoint ? "" : ApplnURI) + endpoint, inputJson,
						auditLogCheck, COOKIENAME, testCaseDTO.getRole(), testCaseDTO.getTestCaseName(), sendEsignetToken);
			}
				
			Map<String, List<OutputValidationDto>> ouputValid = null;
			if (testCaseName.contains("_StatusCode")) {

				OutputValidationDto customResponse = customStatusCodeResponse(String.valueOf(response.getStatusCode()),
						testCaseDTO.getOutput());

				ouputValid = new HashMap<>();
				ouputValid.put(GlobalConstants.EXPECTED_VS_ACTUAL, List.of(customResponse));
			} else if (testCaseName.equals("Mimoto_GetWallets_PermanentlyLocked_Smoke")) {
				String expectedWallet = MimotoUtil.inputstringKeyWordHandeler(testCaseDTO.getOutput(), testCaseName);
				ouputValid = validateWalletStatus(response.asString(), expectedWallet, testCaseDTO,
						response.getStatusCode());
			} else {
				ouputValid = OutputValidationUtil.doJsonOutputValidation(response.asString(), outputJson, testCaseDTO,
						response.getStatusCode());
				if (testCaseName.contains("MockIssuerWellKnown")) {
					validateCredentialConfigurations(response.asString(), outputJson, testCaseDTO,
							response.getStatusCode());
					OutputValidationDto statusValidation = customStatusCodeResponse(
							String.valueOf(response.getStatusCode()), "200");
					ouputValid.computeIfAbsent(GlobalConstants.EXPECTED_VS_ACTUAL,
							key -> new ArrayList<>()).add(statusValidation);
				}
			}

			Reporter.log(ReportUtil.getOutputValidationReport(ouputValid));
			if (!OutputValidationUtil.publishOutputResult(ouputValid))
				throw new AdminTestException("Failed at output validation");
		}
	}

	private void validateCredentialConfigurations(String actualJson, String expectedJson, TestCaseDTO testCaseDTO,
			int responseStatusCode) throws AdminTestException {
		try {
			JSONObject actualConfigurations = new JSONObject(actualJson)
					.getJSONObject("credential_configurations_supported");
			JSONObject expectedConfigurations = new JSONObject(expectedJson)
					.getJSONObject("credential_configurations_supported");

			for (String configurationId : expectedConfigurations.keySet()) {
				if (!actualConfigurations.has(configurationId)) {
					throw new AdminTestException("Missing credential configuration: " + configurationId);
				}
				JSONObject expectedConfiguration = expectedConfigurations.getJSONObject(configurationId);
				JSONObject actualConfiguration = actualConfigurations.getJSONObject(configurationId);
				Map<String, List<OutputValidationDto>> validation = OutputValidationUtil.doJsonOutputValidation(
						actualConfiguration.toString(), expectedConfiguration.toString(), testCaseDTO,
						responseStatusCode);
				Reporter.log(ReportUtil.getOutputValidationReport(validation));
				if (!OutputValidationUtil.publishOutputResult(validation)) {
					throw new AdminTestException("Credential configuration validation failed: " + configurationId);
				}
			}
		} catch (AdminTestException exception) {
			throw exception;
		} catch (Exception exception) {
			throw new AdminTestException("Unable to validate credential configurations: " + exception.getMessage());
		}
	}

	private Map<String, List<OutputValidationDto>> validateWalletStatus(String actualJson, String expectedJson,
			TestCaseDTO testCaseDTO, int responseStatusCode) throws AdminTestException {
		try {
			JSONObject expected = new JSONObject(expectedJson);
			String expectedWalletId = expected.getString("walletId");
			JSONArray wallets = new JSONArray(actualJson);
			for (int index = 0; index < wallets.length(); index++) {
				JSONObject wallet = wallets.getJSONObject(index);
				if (expectedWalletId.equals(wallet.optString("walletId"))) {
					return OutputValidationUtil.doJsonOutputValidation(wallet.toString(), expected.toString(), testCaseDTO,
							responseStatusCode);
				}
			}
			throw new AdminTestException("Wallet list did not contain the expected wallet: " + expectedWalletId);
		} catch (AdminTestException exception) {
			throw exception;
		} catch (Exception exception) {
			throw new AdminTestException("Unable to validate wallet status: " + exception.getMessage());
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
