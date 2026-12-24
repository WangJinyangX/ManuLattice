package io.manulattice.identity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Read only the local acceptance evidence for the exact database used by Testcontainers. */
final class PreparedDatabase {
    private static final String SCANNER = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36";
    static final List<String> RECIPE_FILES = List.of(".dockerignore", "Dockerfile", "fetch-inputs.sh", "inputs.lock.tsv",
            "expected-selected.go.sum", "licenses.sha256", "licenses/busybox-LICENSE", "licenses/go1.27.5-LICENSE",
            "licenses/go1.27.5-PATENTS", "licenses/gosu-1.20-LICENSE", "licenses/krb5-NOTICE",
            "licenses/moby-sys-user-v0.4.1-LICENSE", "licenses/x-sys-v0.51.0-LICENSE", "licenses/x-sys-v0.51.0-PATENTS");

    private PreparedDatabase() { }

    static void requireReceipt(Path project, String ref, String imageId) throws IOException {
        if (ref == null || !ref.matches("manulattice-db:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
                || imageId == null || !imageId.matches("sha256:[0-9a-f]{64}")) {
            throw new IllegalStateException("Prepare and scan the local DB with scripts/prepare-db.mjs before Maven verify");
        }
        var directory = project.resolve(".local/db-acceptance").resolve(ref.substring("manulattice-db:".length()));
        var receiptPath = directory.resolve("receipt.json");
        var reportPath = directory.resolve("scan.json");
        if (!Files.isRegularFile(receiptPath) || !Files.isRegularFile(reportPath) || Files.exists(directory.resolve("failure.json"))) {
            throw new IllegalStateException("The exact local database must have a completed successful safety receipt");
        }
        var receipt = JsonMapper.builder().build().readTree(Files.readString(receiptPath));
        if (!"local-database-runtime-acceptance".equals(receipt.path("kind").stringValue(null))
                || !ref.equals(receipt.path("image").stringValue(null)) || !imageId.equals(receipt.path("imageId").stringValue(null))
                || !"linux/amd64".equals(receipt.path("platform").stringValue(null))
                || !SCANNER.equals(receipt.path("scanner").stringValue(null))
                || !"0.77.0".equals(receipt.path("scannerVersion").stringValue(null))
                || !"original-full-runtime-scan-exited-zero".equals(receipt.path("execution").stringValue(null))
                || !zero(receipt.path("vulnerabilities")) || !zero(receipt.path("secrets"))
                || !receipt.path("promotionAllowed").isBoolean() || receipt.path("promotionAllowed").asBoolean()
                || !sha256(reportPath).equals(receipt.path("reportSha256").stringValue(null))) {
            throw new IllegalStateException("The local database identity or original safety report does not match the receipt");
        }
        var inputs = receipt.path("recipeInputs");
        if (!inputs.isObject() || inputs.size() != RECIPE_FILES.size()) {
            throw new IllegalStateException("The local database recipe differs from the accepted recipe");
        }
        for (String name : RECIPE_FILES) {
            var path = project.resolve("deploy/docker/postgres").resolve(name);
            if (!Files.isRegularFile(path) || Files.isSymbolicLink(path) || !sha256(path).equals(inputs.path(name).stringValue(null))) {
                throw new IllegalStateException("The local database recipe differs from the accepted recipe");
            }
        }
    }

    private static boolean zero(JsonNode node) {
        return node.isIntegralNumber() && node.intValue() == 0;
    }

    private static String sha256(Path path) throws IOException {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            try (var stream = Files.newInputStream(path)) {
                var buffer = new byte[64 * 1024];
                int length;
                while ((length = stream.read(buffer)) != -1) digest.update(buffer, 0, length);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required", e);
        }
    }
}
