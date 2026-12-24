package io.inji.testrig.apirig.mimoto.conformance.core.config;

import java.io.File;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.json.JSONObject;
import org.yaml.snakeyaml.Yaml;

import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceModuleResult;

/**
 * A conformance plan as configured on disk: a folder holding {@code plan.yml} and {@code
 * config.json}. The folder path below the plans root is the plan key. Adding a plan that an
 * existing driver can handle needs no Java.
 *
 * <pre>
 * planName:          suite plan name (must be one the suite offers)
 * displayName:       optional name for this rig's logs; defaults to planName
 * driver:            which ConformanceModuleDriver plays the tester, see
 *                    ConformanceDriverFactory (oid4vp-wallet)
 * credentialFormat:  credential the wallet must share (mso_mdoc)
 * variants:          named suite variant selections, with optional configOverrides maps
 * prerequisites:     rig test cases (uniqueIdentifier) that must run before the plan;
 *                    their blocks are in the plan's suite file
 *                    testNgXmlFiles/conformance/&lt;plan key&gt;.xml
 * modules:           suite module name -> action (the driver's), expectedResult ('|' separated)
 * </pre>
 */
public record ConformancePlanConfig(String key, String suitePlanName, String displayName, String driver, String credentialFormat,
									List<ConformanceVariant> variants, List<String> prerequisiteTestCaseIds,
									Map<String, ConformanceModuleScenario> moduleScenarios,
									String suiteConfigTemplate) {

	private static final String PLANS_DIR = "mimoto/Conformance";
	private static final String PLAN_FILE = "plan.yml";
	private static final String CONFIG_FILE = "config.json";

	/**
	 * The folder holding all plans, inside the extracted test resources.
	 */
	public static Path plansFolder(String resourcePath) {
		return Path.of(resourcePath, PLANS_DIR);
	}

	/**
	 * The plan key is the plan folder's path below the plans folder, e.g.
	 * oid4vp/wallet/VP1FinalWalletMdoc.
	 */
	public static ConformancePlanConfig load(Path plansFolder, Path planFolder) {
		String key = plansFolder.relativize(planFolder).toString().replace(File.separatorChar, '/');
		try (Reader reader = Files.newBufferedReader(planFolder.resolve(PLAN_FILE), StandardCharsets.UTF_8)) {
			Map<String, Object> planYml = new Yaml().load(reader);
			String planName = requiredField(planYml, "planName", key);
			String displayName = optionalField(planYml, "displayName").orElse(planName);
			String configJson = Files.readString(planFolder.resolve(CONFIG_FILE), StandardCharsets.UTF_8);
			new JSONObject(configJson); // Fail before running prerequisites if config.json is not valid JSON.
			return new ConformancePlanConfig(key, planName, displayName, requiredField(planYml, "driver", key), requiredField(planYml, "credentialFormat", key), parseVariants(planYml, key), toStringList(planYml.get("prerequisites")), parseScenarios(planYml.get("modules"), key), configJson);
		} catch (IOException e) {
			throw new IllegalStateException("Cannot read conformance plan " + key + " in " + planFolder, e);
		}
	}

	/**
	 * Every plan folder anywhere under {@code plansFolder}, in path order.
	 */
	public static List<ConformancePlanConfig> loadAll(Path plansFolder) {
		try (Stream<Path> dirs = Files.walk(plansFolder)) {
			return dirs.filter(d -> Files.isRegularFile(d.resolve(PLAN_FILE))).sorted().map(d -> load(plansFolder, d)).toList();
		} catch (IOException e) {
			throw new IllegalStateException("Cannot list conformance plans in " + plansFolder, e);
		}
	}

	private static String requiredField(Map<?, ?> yml, String field, String key) {
		Object value = yml.get(field);
		if (value == null || value.toString().isBlank()) {
			throw new IllegalStateException("Conformance plan " + key + ": '" + field + "' is missing in " + PLAN_FILE);
		}
		return value.toString().trim();
	}

	private static Optional<String> optionalField(Map<String, Object> yml, String field) {
		Object value = yml.get(field);
		return value == null || value.toString().isBlank() ? Optional.empty() : Optional.of(value.toString().trim());
	}

	/**
	 * Returns the variant with the given name. Throws IllegalStateException if the plan has none.
	 */
	public ConformanceVariant variant(String name) {
		return variants.stream().filter(v -> v.name().equals(name)).findFirst()
				.orElseThrow(() -> new IllegalStateException("Conformance plan " + key + ": unknown variant '" + name + "'"));
	}

	private static List<ConformanceVariant> parseVariants(Map<String, Object> yml, String key) {
		Object value = yml.get("variants");
		if (!(value instanceof List<?> entries) || entries.isEmpty()) {
			throw new IllegalStateException("Conformance plan " + key + ": 'variants' must be a nonempty list in " + PLAN_FILE);
		}
		List<ConformanceVariant> result = new ArrayList<>();
		Set<String> names = new HashSet<>();
		for (Object entry : entries) {
			if (!(entry instanceof Map<?, ?> fields)) {
				throw new IllegalStateException("Conformance plan " + key + ": each variant must be a map");
			}
			String name = requiredField(fields, "name", key);
			if (!name.matches("[A-Za-z0-9_-]+") || !names.add(name)) {
				throw new IllegalStateException("Conformance plan " + key + ": invalid or duplicate variant name '" + name + "'");
			}
			Object selection = fields.get("selection");
			if (!(selection instanceof Map<?, ?> map) || map.isEmpty() || map.entrySet().stream().anyMatch(e -> e.getKey() == null || e.getValue() == null || e.getValue() instanceof Map || e.getValue() instanceof List || e.getValue().toString().isBlank())) {
				throw new IllegalStateException("Conformance plan " + key + ", variant " + name + ": 'selection' must be a nonempty map of scalar values");
			}
			Object overrides = fields.get("configOverrides");
			if (overrides != null && !(overrides instanceof Map<?, ?>)) {
				throw new IllegalStateException("Conformance plan " + key + ", variant " + name + ": 'configOverrides' must be a map");
			}
			result.add(new ConformanceVariant(name, new JSONObject(map).toString(), overrides == null ? null : new JSONObject((Map<?, ?>) overrides).toString()));
		}
		return List.copyOf(result);
	}

	private static List<String> toStringList(Object value) {
		if (!(value instanceof List<?> list) || list.isEmpty()) {
			throw new IllegalStateException("'prerequisites' must be a nonempty list in " + PLAN_FILE);
		}
		return list.stream().map(Object::toString).toList();
	}

	private static Map<String, ConformanceModuleScenario> parseScenarios(Object value, String key) {
		if (!(value instanceof Map<?, ?> modules) || modules.isEmpty()) {
			throw new IllegalStateException("Conformance plan " + key + ": 'modules' is missing in " + PLAN_FILE);
		}
		Map<String, ConformanceModuleScenario> result = new LinkedHashMap<>();
		modules.forEach((name, spec) -> {
			String context = key + ", module '" + name + "'";
			if (!(spec instanceof Map<?, ?> fields)) {
				throw new IllegalStateException("Conformance plan " + context + " must be a map in " + PLAN_FILE);
			}
			String action = requiredField(fields, "action", context);
			String expectedResult = requiredField(fields, "expectedResult", context);
			Set<ConformanceModuleResult> accepted = Arrays.stream(expectedResult.split("\\|"))
					.map(String::trim).map(ConformanceModuleResult::fromSuite)
					.collect(Collectors.toCollection(LinkedHashSet::new));
			result.put(name.toString(), new ConformanceModuleScenario(name.toString(), action, accepted));
		});
		return result;
	}
}
