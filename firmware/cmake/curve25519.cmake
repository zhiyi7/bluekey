# Unmodified sources from https://monocypher.org/download/monocypher-4.0.3.tar.gz
# SHA-512 40904ada5c7ee4f7741733e38b69a30a4b0561cbffba5ffe7c2dce16136d540251ec0d9056ff606510d3b5b708fb8a40db7e0870d4a0b2dc17ba2bfb880f8965
# Inherit target optimizations. RFC 8032 Ed25519 requires the optional SHA-512 module.
function(steadkey_add_curve25519 target main_dir)
    set(src "${main_dir}/../third_party/monocypher/src")
    target_sources(${target} PRIVATE "${main_dir}/hal/curve25519.c"
        "${src}/monocypher.c" "${src}/optional/monocypher-ed25519.c")
    target_include_directories(${target} PRIVATE "${src}")
endfunction()
