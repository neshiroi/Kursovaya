#pragma once

#include <QByteArray>
#include <QString>
#include <cstddef>
#include <openssl/crypto.h>

inline void clearSensitive(QByteArray &value)
{
    if (!value.isEmpty() && value.isDetached())
        OPENSSL_cleanse(value.data(), value.size());
    value.clear();
}

inline void clearSensitive(QString &value)
{
    if (!value.isEmpty() && value.isDetached())
        OPENSSL_cleanse(value.data(), value.size() * sizeof(QChar));
    value.clear();
}

template<typename Byte, std::size_t Size>
inline void clearSensitive(Byte (&value)[Size])
{
    static_assert(sizeof(Byte) == 1);
    OPENSSL_cleanse(value, sizeof(value));
}
