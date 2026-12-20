export function hexBytes(bytes, separator = "") {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join(separator);
}
