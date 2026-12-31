# Allow only the exact observed, temporary same-official-index I/O failure.
# The corresponding apk invocation still verifies every repository signature.
BEGIN {
    prefix = "WARNING: fetching https://dl-3.alpinelinux.org/alpine/v" release "/"
    main = prefix "main/" arch "/APKINDEX.tar.gz: I/O error"
    community = prefix "community/" arch "/APKINDEX.tar.gz: I/O error"
}
{
    line = $0
    sub(/\r$/, "", line)
    if (line == main || line == community) transient = 1
    else if (line == "ERROR: Refusing to use untrusted repository indexes: I/O error" ||
             line == "ERROR: Failed to open apk database: I/O error") { }
    else if (tolower(line) ~ /^[[:space:]]*(error|warning):/) bad = 1
    if (tolower(line) ~ /certificate|signature|(^|[^0-9])429([^0-9]|$)|too many requests|permission denied|unauthorized|forbidden/) bad = 1
}
END { exit !(transient && !bad) }
