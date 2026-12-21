#pragma once

#include <QString>

namespace PasswordPolicy {

inline bool validate(const QString &password, QString *error = nullptr)
{
    if (!password.isValidUtf16()) {
        if (error) *error = "Пароль содержит некорректный символ.";
        return false;
    }
    if (QStringView(password).trimmed().isEmpty()) {
        if (error) *error = "Пароль не может состоять только из пробелов.";
        return false;
    }
    qsizetype length = 0;
    for (QChar ch : password) {
        if (!ch.isLowSurrogate())
            ++length;
    }
    if (length < 8) {
        if (error)
            *error = "Пароль должен содержать не менее 8 символов.";
        return false;
    }

    return true;
}

}
