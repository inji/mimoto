/**
 * OpenID conformance automation for mimoto. The terms below are used across this package and its
 * subpackages.
 *
 * <ul>
 *   <li><b>Suite</b>: the OpenID Foundation conformance suite, an external service (source at
 *       gitlab.com/openid/conformance-suite). It is not a TestNG suite; a TestNG suite file is called
 *       a suite XML.</li>
 *   <li><b>Plan</b>: a test plan that the suite runs. In this rig it is a folder under
 *       {@code mimoto/Conformance} holding {@code plan.yml} and {@code config.json}. A plan created on
 *       the suite is a {@code SuitePlan}.</li>
 *   <li><b>Module</b>: one test inside a suite plan, run by the suite. The rig runs each module as one
 *       TestNG case.</li>
 *   <li><b>Variant</b>: one named choice of suite options for a plan, such as the credential format or
 *       the response mode.</li>
 *   <li><b>Scenario</b>: what the tester does for one module, and which suite results are accepted for
 *       it. Written under {@code modules:} in {@code plan.yml}.</li>
 *   <li><b>Driver</b>: the code that plays the tester's part against the product, for one protocol. See
 *       {@code ConformanceDriverFactory}.</li>
 *   <li><b>Tester</b>: the role a driver plays. It does what a person would do with the product during
 *       a conformance run.</li>
 *   <li><b>Product</b>: the system under test. In this rig that is mimoto.</li>
 *   <li><b>Placeholder</b>: a screenshot slot in the suite's log that is waiting for an image.</li>
 * </ul>
 */
package io.inji.testrig.apirig.mimoto.conformance;
