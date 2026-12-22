package io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Works out which credentials of one format the wallet can share for a DCQL request, from mimoto's
 * matching-credentials result. It makes no network calls: it works only on the JSON it is given.
 */
final class CredentialSelector {
	private final String credentialFormat;

	/**
	 * Creates a selector that only considers credentials of the given format.
	 */
	CredentialSelector(String credentialFormat) {
		this.credentialFormat = credentialFormat;
	}

	/**
	 * Whether mimoto's matching result satisfies every required credential set: each needs at least
	 * one option whose queries all have a credential of the plan's format. Without credential sets,
	 * every query is required.
	 */
	boolean canSatisfy(JSONObject matchingCredentials) {
		Set<String> queriesWithCredential = new HashSet<>();
		JSONArray queryGroups = matchingCredentials.optJSONArray("queryGroups");
		for (int i = 0; queryGroups != null && i < queryGroups.length(); i++) {
			JSONObject queryGroup = queryGroups.getJSONObject(i);
			if (firstCredentialOfFormat(queryGroup) != null) {
				queriesWithCredential.add(queryGroup.getString("queryId"));
			}
		}
		JSONArray credentialSets = matchingCredentials.optJSONArray("credentialSets");
		if (credentialSets == null || credentialSets.isEmpty()) {
			return queryGroups != null && queriesWithCredential.size() == queryGroups.length();
		}
		for (int i = 0; i < credentialSets.length(); i++) {
			JSONObject credentialSet = credentialSets.getJSONObject(i);
			if (credentialSet.optBoolean("required", true) && !hasSatisfiedOption(credentialSet, queriesWithCredential)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Selects the first credential of the plan's format for each query kept by the required sets.
	 * Empty when the required sets can't be satisfied.
	 */
	JSONArray selectionsToShare(JSONObject matchingCredentials) {
		JSONArray selections = new JSONArray();
		JSONArray queryGroups = matchingCredentials.optJSONArray("queryGroups");
		if (queryGroups == null) {
			return selections;
		}
		Map<String, JSONObject> credentialByQueryId = new LinkedHashMap<>();
		for (int i = 0; i < queryGroups.length(); i++) {
			JSONObject queryGroup = queryGroups.getJSONObject(i);
			JSONObject credential = firstCredentialOfFormat(queryGroup);
			if (credential != null) {
				credentialByQueryId.putIfAbsent(queryGroup.getString("queryId"), credential);
			}
		}
		List<RequiredCredentialSet> requiredSets = new ArrayList<>();
		JSONArray credentialSets = matchingCredentials.optJSONArray("credentialSets");
		if (credentialSets == null || credentialSets.isEmpty()) {
			// Without credential_sets every query is required.
			for (int i = 0; i < queryGroups.length(); i++) {
				if (!credentialByQueryId.containsKey(queryGroups.getJSONObject(i).getString("queryId"))) {
					return selections;
				}
			}
		}
		for (int i = 0; credentialSets != null && i < credentialSets.length(); i++) {
			JSONObject credentialSet = credentialSets.getJSONObject(i);
			if (!credentialSet.optBoolean("required", true)) {
				continue;
			}
			List<Set<String>> options = credentialSetOptions(credentialSet);
			List<Set<String>> availableOptions = options.stream().filter(credentialByQueryId.keySet()::containsAll).toList();
			if (availableOptions.isEmpty()) {
				return selections;
			}
			Set<String> queryIds = new HashSet<>();
			options.forEach(queryIds::addAll);
			requiredSets.add(new RequiredCredentialSet(queryIds, availableOptions));
		}
		findExcludedQueries(requiredSets, 0, Set.of(), Set.of()).ifPresent(excluded -> {
			credentialByQueryId.forEach((queryId, credential) -> {
				if (!excluded.contains(queryId)) {
					selections.put(new JSONObject().put("queryId", queryId)
							.put("selectedCredentialIds", new JSONArray().put(credential.getString("credentialId"))));
				}
			});
		});
		return selections;
	}

	private JSONObject firstCredentialOfFormat(JSONObject queryGroup) {
		JSONArray availableCredentials = queryGroup.optJSONArray("availableCredentials");
		for (int i = 0; availableCredentials != null && i < availableCredentials.length(); i++) {
			JSONObject credential = availableCredentials.getJSONObject(i);
			if (credentialFormat.equalsIgnoreCase(credential.optString("format"))) {
				return credential;
			}
		}
		return null;
	}

	private static boolean hasSatisfiedOption(JSONObject credentialSet, Set<String> queriesWithCredential) {
		return credentialSetOptions(credentialSet).stream().anyMatch(queriesWithCredential::containsAll);
	}

	private static List<Set<String>> credentialSetOptions(JSONObject credentialSet) {
		List<Set<String>> options = new ArrayList<>();
		JSONArray optionsJson = credentialSet.getJSONArray("options");
		for (int i = 0; i < optionsJson.length(); i++) {
			JSONArray queryIds = optionsJson.getJSONArray(i);
			Set<String> option = new HashSet<>();
			for (int j = 0; j < queryIds.length(); j++) {
				option.add(queryIds.getString(j));
			}
			options.add(option);
		}
		return options;
	}

	// Choosing an option in a credential set selects its queries and omits the rest of that set's
	// queries. The search tries the options of each set in turn and backtracks when two sets conflict.
	private static Optional<Set<String>> findExcludedQueries(List<RequiredCredentialSet> sets, int index,
															  Set<String> included, Set<String> excluded) {
		if (index == sets.size()) {
			return Optional.of(excluded);
		}
		RequiredCredentialSet requiredSet = sets.get(index);
		for (Set<String> option : requiredSet.availableOptions()) {
			Set<String> omitted = new HashSet<>(requiredSet.queryIds());
			omitted.removeAll(option);
			if (!Collections.disjoint(option, excluded) || !Collections.disjoint(omitted, included)) {
				continue;
			}
			Set<String> nextIncluded = new HashSet<>(included);
			nextIncluded.addAll(option);
			Set<String> nextExcluded = new HashSet<>(excluded);
			nextExcluded.addAll(omitted);
			Optional<Set<String>> result = findExcludedQueries(sets, index + 1, nextIncluded, nextExcluded);
			if (result.isPresent()) {
				return result;
			}
		}
		return Optional.empty();
	}

	private record RequiredCredentialSet(Set<String> queryIds, List<Set<String>> availableOptions) {
	}
}
