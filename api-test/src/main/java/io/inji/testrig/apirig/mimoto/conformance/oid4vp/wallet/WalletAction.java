package io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet;

import java.util.Arrays;

/**
 * What the tester does in the wallet for an OID4VP module; the {@code action} field of plan.yml.
 */
public enum WalletAction {
	/**
	 * Accept the request and share the credential.
	 */
	PRESENT,
	/**
	 * The wallet must refuse the request itself.
	 */
	REJECT_ON_REQUEST,
	/**
	 * The request is valid but nothing in the wallet matches: mimoto must offer nothing, then the
	 * user rejects.
	 */
	REJECT_NO_MATCH;

	/**
	 * Parses an action name from a plan file, ignoring case and surrounding whitespace. Throws
	 * IllegalStateException for an unknown name.
	 */
	public static WalletAction fromPlan(String value) {
		for (WalletAction action : values()) {
			if (action.name().equalsIgnoreCase(value == null ? null : value.trim())) {
				return action;
			}
		}
		throw new IllegalStateException("Unknown action '" + value + "', expected one of " + Arrays.stream(values()).map(a -> a.name().toLowerCase()).toList());
	}
}
