package io.inji.testrig.apirig.mimoto.conformance;

import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformancePlanConfig;
import io.inji.testrig.apirig.mimoto.conformance.core.driver.ConformanceModuleDriver;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceSuiteClient;
import io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet.MimotoWalletClient;
import io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet.Oid4vpWalletDriver;

/**
 * The one place where the generic engine ({@code core}) meets the protocol packages. A plan's
 * {@code driver} field is looked up here. To add a driver, add a case to both switches below: one
 * in validate and one in create.
 */
public final class ConformanceDriverFactory {
	private ConformanceDriverFactory() {
	}

	/**
	 * Checks a plan's scenarios and variants with its driver before anything is created on the
	 * suite. Throws IllegalStateException for an unknown driver key.
	 */
	public static void validate(ConformancePlanConfig plan) {
		switch (plan.driver()) {
			case "oid4vp-wallet" -> Oid4vpWalletDriver.validate(plan);
			default -> throw new IllegalStateException("Unknown driver '" + plan.driver() + "' in plan " + plan.key());
		}
	}

	/**
	 * Returns the driver that plays the tester for the plan's driver key. Throws
	 * IllegalStateException for an unknown key.
	 */
	public static ConformanceModuleDriver create(ConformancePlanConfig plan, ConformanceSuiteClient suite, MimotoWalletClient wallet) {
		return switch (plan.driver()) {
			case "oid4vp-wallet" -> new Oid4vpWalletDriver(suite, wallet, plan.credentialFormat());
			default -> throw new IllegalStateException("Unknown driver '" + plan.driver() + "' in plan " + plan.key());
		};
	}
}
