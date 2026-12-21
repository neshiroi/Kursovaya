#pragma once

#include "models/otp_profile.h"

namespace SecretGenerator {
    inline constexpr int Sha1Bytes = 20;

    bool generate(QString &secret, OtpAlgorithm algorithm = OtpAlgorithm::Sha1);
}
