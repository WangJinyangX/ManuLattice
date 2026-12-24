package io.manulattice.identity;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class PreparedDatabaseTest {
    private static final String REF = "manulattice-db:fixture";
    private static final String IMAGE = "sha256:" + "a".repeat(64);
    @TempDir Path project;

    private Path fixture() throws Exception {
        var directory = project.resolve(".local/db-acceptance/fixture");
        Files.createDirectories(directory);
        Files.writeString(directory.resolve("scan.json"), "synthetic-report-for-receipt-contract");
        Map<String, String> inputs = new LinkedHashMap<>();
        for (String name : PreparedDatabase.RECIPE_FILES) {
            Path path = project.resolve("deploy/docker/postgres").resolve(name);
            Files.createDirectories(path.getParent());
            Files.writeString(path, "synthetic input: " + name);
            inputs.put(name, digest(path));
        }
        Map<String, Object> receipt = new LinkedHashMap<>();
        receipt.put("kind", "local-database-runtime-acceptance");
        receipt.put("image", REF);
        receipt.put("imageId", IMAGE);
        receipt.put("platform", "linux/amd64");
        receipt.put("scanner", "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36");
        receipt.put("scannerVersion", "0.77.0");
        receipt.put("execution", "original-full-runtime-scan-exited-zero");
        receipt.put("vulnerabilities", 0);
        receipt.put("secrets", 0);
        receipt.put("promotionAllowed", false);
        receipt.put("reportSha256", digest(directory.resolve("scan.json")));
        receipt.put("recipeInputs", inputs);
        Files.writeString(directory.resolve("receipt.json"), JsonMapper.builder().build().writeValueAsString(receipt));
        return directory;
    }

    @Test void acceptsMatchingPreparedReceipt() throws Exception {
        fixture();
        assertDoesNotThrow(() -> PreparedDatabase.requireReceipt(project, REF, IMAGE));
    }

    @Test void rejectsFailedOrMissingAcceptanceAndDifferentImage() throws Exception {
        assertThrows(IllegalStateException.class, () -> PreparedDatabase.requireReceipt(project, REF, IMAGE));
        Path directory = fixture();
        assertThrows(IllegalStateException.class, () -> PreparedDatabase.requireReceipt(project, REF, "sha256:" + "b".repeat(64)));
        Files.writeString(directory.resolve("failure.json"), "synthetic failure");
        assertThrows(IllegalStateException.class, () -> PreparedDatabase.requireReceipt(project, REF, IMAGE));
    }

    @Test void rejectsChangedReportOrRecipe() throws Exception {
        Path directory = fixture();
        Files.writeString(directory.resolve("scan.json"), "changed report");
        assertThrows(IllegalStateException.class, () -> PreparedDatabase.requireReceipt(project, REF, IMAGE));
        Files.writeString(directory.resolve("scan.json"), "synthetic-report-for-receipt-contract");
        Files.writeString(project.resolve("deploy/docker/postgres/Dockerfile"), "changed recipe");
        assertThrows(IllegalStateException.class, () -> PreparedDatabase.requireReceipt(project, REF, IMAGE));
    }

    private static String digest(Path path) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
    }
}
