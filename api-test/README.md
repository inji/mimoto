# Mimoto API Test Rig

## Overview

The **Mimoto API Test Rig** is designed for the execution of module-wise automation API tests for the mimoto module. This test rig utilizes **Java REST Assured** and **TestNG** frameworks to automate testing of the mimoto module API functionalities. The key focus is to validate the Getting Issuers, Download VC, Binding OTP, Wallet OTP and related functionalities provided by the mimoto module.

---

## Test Categories

- **Smoke**: Contains only positive test scenarios for quick verification.
- **Regression**: Includes all test scenarios, covering both positive and negative cases.

---

## Coverage

This test rig covers only **external API endpoints** exposed by the mimoto module.

---

## Pre-requisites

Before running the automation tests, ensure the following software is installed on the machine:

- **Java 21** ([download here](https://jdk.java.net/))
- **Maven 3.9.6** or higher ([installation guide](https://maven.apache.org/install.html))
- **Lombok** (Refer to [Lombok Project](https://projectlombok.org/))
- **setting.xml** ([download here](https://github.com/mosip/mosip-functional-tests/blob/master/settings.xml))
- **apitest-commons** library should be cloned and the JAR should be built. Refer to ([README](https://github.com/mosip/mosip-functional-tests/blob/release-1.3.0/apitest-commons/README.md))

### For Windows

- **Git Bash 2.18.0** or higher
- Ensure the `settings.xml` file is present in the `.m2` folder.

### For Linux

- The `settings.xml` file should be present in two places:
  - In the regular Maven configuration folder (`/conf`)
  - Under `/usr/local/maven/conf/`

---

## Access Test Automation Code

You can access the test automation code using either of the following methods:

### From Browser

1. Clone or download the repository as a zip file from [GitHub](https://github.com/inji/mimoto).
2. Unzip the contents to your local machine.
3. Open a terminal (Linux) or command prompt (Windows) and continue with the following steps.

### From Git Bash

1. Copy the Git repository URL: `https://github.com/inji/mimoto`
2. Open **Git Bash** on your local machine.
3. Run the following command to clone the repository:
   ```sh
   git clone https://github.com/inji/mimoto
   ```

---

## Build Test Automation Code

Once the repository is cloned or downloaded, follow these steps to build and install the test automation code:

1. Navigate to the project directory:
   ```sh
   cd api-test
   ```

2. Build the project using Maven:
   ```sh
   mvn clean install -Dgpg.skip=true -Dmaven.gitcommitid.skip=true
   ```

This will download the required dependencies and prepare the test suite for execution.

---

## Execute Test Automation Suite

You can execute the test automation code using either of the following methods:

### Using Jar

To execute the tests using Jar, use the following steps:

1. Navigate to the `target` directory where the JAR file is generated:
   ```sh
   cd target/
   ```

2. Run the automation test suite JAR file:
   ```
   java -Dmodules=mimoto -Denv.user=api-internal.<env_name> -Denv.endpoint=<base_env> -Denv.testLevel=smokeAndRegression -jar apitest-mimoto-1.0.0-alpha.1-jar-with-dependencies.jar
   ```
   
# Using Eclipse IDE

To execute the tests using Eclipse IDE, use the following steps:

## 1. **Install Eclipse (Latest Version)**
   - Download and install the latest version of Eclipse IDE from the [Eclipse Downloads](https://www.eclipse.org/downloads/).

## 2. **Import the Maven Project**

   After Eclipse is installed, follow these steps to import the Maven project:

   - Open Eclipse IDE.
   - Go to `File` > `Import`.
   - In the **Import** wizard, select `Maven` > `Existing Maven Projects`, then click **Next**.
   - Browse to the location where the `api-test` folder is saved (either from the cloned Git repository or downloaded zip).
   - Select the folder, and Eclipse will automatically detect the Maven project. Click **Finish** to import the project.

## 3. **Build the Project**

   - Right-click on the project in the **Project Explorer** and select `Maven` > `Update Project`.
   - This will download the required dependencies as defined in the `pom.xml` and ensure everything is correctly set up.

## 4. **Run the Tests**

   To execute the test automation suite, you need to configure the run parameters in Eclipse:

   - Go to `Run` > `Run Configurations`.
   - In the **Run Configurations** window, create a new configuration for your tests:
     - Right-click on **Java Application** and select **New**.
     - In the **Main** tab, select the project by browsing the location where the `api-test` folder is saved, and select the **Main class** as `io.inji.testrig.apirig.mimoto.testrunner.InjiTestRunner`.
   - In the **Arguments** tab, add the necessary **VM arguments**:
     - **VM Arguments**:
       ```
       -Dmodules=mimoto -Denv.user=api-internal.<env_name> -Denv.endpoint=<base_env> -Denv.testLevel=smokeAndRegression```

## 5. **Run the Configuration**

   - Once the configuration is set up, click **Run** to execute the test suite.
   - The tests will run, and the results will be shown in the **Console** tab of Eclipse.

   **Note**: You can also run in **Debug Mode** to troubleshoot issues by setting breakpoints in your code and choosing `Debug` instead of `Run`.

---

## 6. **View Test Results**

   - After the tests are executed, you can view the detailed results in the `api-test\testng-report` directory.
   - Two reports will gets generated
       - First report is for pre-requisite testcases
       - Second report is for core testcases

---

## Details of Arguments Used

- **env.user**: Replace `<env_name>` with the appropriate environment name (e.g., `dev`, `qa`, etc.).
- **env.endpoint**: The environment where the application under test is deployed. Replace `<base_env>` with the correct base URL for the environment (e.g., `https://api-internal.<env_name>.mosip.net`).
- **env.testLevel**: Set this to `smoke` to run only smoke test cases, or `smokeAndRegression` to run both smoke and regression tests.
- **jar**: Specify the name of the JAR file to execute. The version will change according to the development code version. For example, the current version may look like `apitest-mimoto-1.0.0-alpha.1-jar-with-dependencies.jar`.

### Build and Run Info

To run the tests for both **Smoke** and **Regression**:

1. Ensure the correct environment and test level parameters are set.
2. Execute the tests as shown in the command above to validate mimoto API functionalities.

### Configuration maps

Update the below values while running the automation in rancher (supply them as Kubernetes **Secrets**) or in mimoto.propertes file for local run:

1. google.client.id
2. google.client.secret
3. google.refresh.token

Update the below **config maps** if required 
1. testCasesToExecute=TC_Mimoto_GetAllIssuers_01 (Pass the unique Identifier of the testcase that has to be ran)

---

## OID4VP Conformance Suite Automation (Test a Wallet)

Besides the API tests above, this rig can run the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite) **OID4VP 1.0 Final – Test a Wallet** plans against mimoto (the wallet behind inji-web), with no browser. The rig plays the user and calls mimoto's APIs; the suite plays the verifier.

It is a separate entry point (`ConformancePlanRunner`) and does not run with the regular `InjiTestRunner`.

### Available plans

| Plan key (`conformance.plans`) | Credential | Prerequisite download |
|---|---|---|
| `oid4vp/wallet/VP1FinalWalletMdoc` | `mso_mdoc` (MockMdl) | Google login, create/unlock wallet, download MockMdl |
| `oid4vp/wallet/VP1FinalWalletSdJwt` | `dc+sd-jwt` (Mock SD-JWT) | Google login, create/unlock wallet, add identity, download Mock SD-JWT |

Each plan runs its variants (DID, X.509 SAN DNS, X.509 hash) one after another.

Plan definitions live in `src/main/resources/mimoto/Conformance/oid4vp/wallet/<Plan>/` (`plan.yml` and `config.json`). Each plan has a TestNG suite file at `testNgXmlFiles/conformance/oid4vp/wallet/<Plan>.xml`.

### How a run works

1. For each selected plan and variant, TestNG runs the plan's prerequisite test cases (login, wallet, credential download).
2. `ConformancePlanTest` creates the plan on the conformance suite and runs one TestNG case per suite module.
3. For each module the rig starts it, waits until it is `WAITING`, then acts as the user: share the credential (`present`), expect mimoto to refuse the request (`reject_on_request`), or expect no matching credential and then reject (`reject_no_match`).
4. The module result must match `expectedResult` in `plan.yml`. Modules run one at a time.
5. Reports are written to `testng-report/conformance/<yyyyMMdd-HHmmss>-<id>/` (open its `index.html`). Per variant: `<plan key>/<variant>/testng/` (TestNG reports) and `suite/` (the suite's HTML report, signed `plan-<id>.zip`, and module logs).
6. If `push-reports-to-s3=yes` in the config, the whole run folder is uploaded to S3 under `mimoto/conformance/<run folder>/`, with the index uploaded last. An upload failure makes the process exit non-zero; the local files are kept. The framework's own upload of individual HTML reports is unchanged and separate.

The process exits non-zero if any variant has no passing module or any test fails. Negative modules usually end as `REVIEW`; a human must check them in the suite report before submitting for certification.

### 1. Conformance suite

Use the hosted suite (`https://www.certification.openid.net`, needs an API token) or a suite you run yourself ([setup guide](https://gitlab.com/openid/conformance-suite/-/wikis/Developers/Build-&-Run)).

Mimoto must be able to reach the suite, so it needs a public https URL. For a local suite, expose it with a tunnel such as ngrok or cloudflared.

### 2. Configure

**`src/main/resources/config/mimoto.properties`**

Declare each `conformance.*` key in this file (a blank value is fine). An environment variable with the exact same name, e.g. `conformance.baseUrl`, takes precedence over the file value.

| Property | Meaning |
|---|---|
| `conformance.baseUrl` | Required. URL the rig uses to call the suite (e.g. `https://localhost:8443` or the hosted suite URL). |
| `conformance.apiToken` | Only for a suite that requires login. |
| `conformance.allowUntrustedTls` | Default `false` (certificates verified). Set `true` only for a local suite with a self-signed certificate, e.g. `https://localhost:8443`. |
| `conformance.plans` | Comma separated plan keys to run. Empty runs all plans. |
| `conformance.modules` | Comma separated suite module names to run, e.g. `oid4vp-1final-wallet-happy-flow`. Empty runs all. |
| `conformance.moduleTimeoutSeconds` | Max wait for one module. Default 240. |

**Verifier keys (environment variables).** The suite acts as the verifier and needs a JWKS, with private keys, to sign request objects and decrypt encrypted (`direct_post.jwt`) responses. Set it with one of the variables below.

| Variable | Used by | Meaning |
|---|---|---|
| `CONFORMANCE_WALLET_JWKS_FILE` | `decentralized_identifier` variants | Path to a file with the JWKS (`{"keys": [...]}`). |
| `CONFORMANCE_WALLET_JWKS` | same | The JWKS JSON itself; used if the `_FILE` variable is not set. |
| `CONFORMANCE_X509_WALLET_JWKS_FILE` | both X.509 variants | Path to the certificate-backed JWKS. |
| `CONFORMANCE_X509_WALLET_JWKS` | same | The JWKS JSON itself; used if the `_FILE` variable is not set. |

The X.509 JWKS needs an ES256 signing key with its `x5c` chain and an ECDH-ES encryption key. In a cluster, supply the JSON from a Secret.

### 3. Build

Same as the regular rig (see [Build Test Automation Code](#build-test-automation-code)):

```sh
cd api-test
mvn clean install -Dgpg.skip=true -Dmaven.gitcommitid.skip=true
```

### 4. Run

**IDE** – run `io.inji.testrig.apirig.mimoto.testrunner.ConformancePlanRunner` with the working directory set to `api-test` and VM options:

```
-Dmodules=mimoto -Denv.endpoint=https://api-internal.dev-int-inji.mosip.net -Denv.user=api-internal.dev-int-inji -Denv.testLevel=smokeAndRegression
```

### Adding a plan

1. Create `src/main/resources/mimoto/Conformance/<protocol>/<role>/<PlanName>/` with `config.json` (the suite plan config; `$INJIWEB_AUTHORIZE_URL$` is replaced at run time) and `plan.yml` (`planName`, `driver`, `credentialFormat`, `variants`, `prerequisites`, `modules`).
2. Add `testNgXmlFiles/conformance/<protocol>/<role>/<PlanName>.xml`: the prerequisite `<test>` blocks, then a `<test>` with `<parameter name="plan" value="<plan key>"/>` running `ConformancePlanTest`. Every id under `prerequisites` must belong to a block in this file.

---

## License

This project is licensed under the terms of the [Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/)
