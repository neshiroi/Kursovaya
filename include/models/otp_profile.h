#pragma once
#include "models/account_record.h"
#include <QString>

enum class OtpAlgorithm : quint8 { Sha1, Sha256, Sha512 };

struct OtpProfile {
    OtpAlgorithm algorithm = OtpAlgorithm::Sha1;
    int digits = 6;
    int period = 30;

    bool valid(OtpType type) const {
        return algorithm<=OtpAlgorithm::Sha512 && (digits==6 || digits==8)
            && (period==30 || (type==OtpType::TOTP && period==60));
    }
    QString name() const {
        switch (algorithm) {
        case OtpAlgorithm::Sha1: return "SHA1";
        case OtpAlgorithm::Sha256: return "SHA256";
        case OtpAlgorithm::Sha512: return "SHA512";
        }
        return {};
    }
    bool setName(const QString &text) {
        if (text=="SHA1") algorithm=OtpAlgorithm::Sha1;
        else if (text=="SHA256") algorithm=OtpAlgorithm::Sha256;
        else if (text=="SHA512") algorithm=OtpAlgorithm::Sha512;
        else return false;
        return true;
    }
    bool standard() const {
        return algorithm==OtpAlgorithm::Sha1 && digits==6 && period==30;
    }
};
