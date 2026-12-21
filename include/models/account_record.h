#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

constexpr std::size_t SERVICE_SIZE = 64;
constexpr std::size_t USERNAME_SIZE = 64;
constexpr std::size_t SECRET_SIZE = 64;

enum class OtpType : std::uint8_t {
    TOTP = 0,
    HOTP = 1
};

struct AccountRecord {
    std::uint32_t id = 0;

    char service[SERVICE_SIZE]{};
    char username[USERNAME_SIZE]{};
    char secret[SECRET_SIZE]{};

    OtpType type = OtpType::TOTP;
    std::uint64_t counter = 0;
};

static_assert(
    std::is_trivially_copyable<AccountRecord>::value,
    "AccountRecord must be trivially copyable"
);
