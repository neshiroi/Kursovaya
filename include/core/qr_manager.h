#pragma once
#include "core/otpauth_parser.h"
#include <QImage>

namespace QrManager {
bool readFile(const QString &path, OtpImport &result, QString &error);
bool readBytes(QByteArrayView bytes, OtpImport &result, QString &error);
bool readImage(const QImage &source, OtpImport &result, QString &error);
QImage generate(const AccountSummary &row, QByteArrayView secret, QString &error);
}
