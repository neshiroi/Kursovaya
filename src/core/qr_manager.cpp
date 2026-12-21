#include "core/qr_manager.h"
#include <QBuffer>
#include <QFileInfo>
#include <QImageReader>
#include <QScopeGuard>
#include <ZXing/ReadBarcode.h>
#include <qrencode.h>

namespace {
constexpr int limit = 8*1024*1024;
bool allowed(QSize size)
{
    return !size.isEmpty() && size.width()<=4096 && size.height()<=4096
        && size.width()*size.height()<=8*1024*1024;
}
}

bool QrManager::readFile(const QString &path, OtpImport &result, QString &error)
{
    result.clear();
    error = "Выберите локальное изображение PNG или JPEG до 8 МБ.";
    QFile file(path);
    if (!QFileInfo(path).isFile() || !file.open(QIODevice::ReadOnly) || file.size()>limit) return false;
    auto bytes = file.read(limit+1);
    const auto wipe = qScopeGuard([&] { clearSensitive(bytes); });
    return file.error()==QFile::NoError && readBytes(bytes,result,error);
}

bool QrManager::readBytes(QByteArrayView bytes, OtpImport &result, QString &error)
{
    result.clear();
    error = "Нужен PNG или JPEG до 8 МБ, до 4096 по стороне и 8 мегапикселей.";
    if (bytes.isEmpty() || bytes.size()>limit) return false;
    QByteArray input = QByteArray::fromRawData(bytes.data(),bytes.size());
    QBuffer device(&input);
    if (!device.open(QIODevice::ReadOnly)) return false;
    const auto format = input.startsWith("\x89PNG\r\n\x1a\n") ? "png" : input.startsWith("\xff\xd8\xff") ? "jpeg" : "";
    if (!*format) return false;
    QImageReader reader(&device,format);
    reader.setAutoDetectImageFormat(false);
    if (!allowed(reader.size()) || reader.imageCount()>1) return false;
    auto image = reader.read();
    const auto wipe = qScopeGuard([&] { if (!image.isNull()) image.fill(0); });
    return readImage(image,result,error);
}

bool QrManager::readImage(const QImage &source, OtpImport &result, QString &error)
{
    result.clear();
    error = "Изображение повреждено или слишком велико.";
    if (!allowed(source.size()) || source.sizeInBytes()>32*1024*1024) return false;
    auto gray = source.convertToFormat(QImage::Format_Grayscale8);
    if (gray.isNull()) return false;
    const auto wipe = qScopeGuard([&] { if (gray.isDetached()) gray.fill(0); });
    const ZXing::ImageView view(gray.constBits(),gray.width(),gray.height(),ZXing::ImageFormat::Lum,
                               static_cast<int>(gray.bytesPerLine()));
    ZXing::ReaderOptions options;
    options.setFormats(ZXing::BarcodeFormat::QRCode).setTryHarder(true).setMaxNumberOfSymbols(2);
    try {
        const auto codes = ZXing::ReadBarcodes(view,options);
        if (codes.size()>1) {
            error = "Найдено несколько QR. Оставьте один код.";
            return false;
        }
        if (codes.empty() || !codes.front().isValid()) {
            error = "QR не найден или повреждён.";
            return false;
        }
        const auto &bytes = codes.front().bytes();
        return OtpAuth::parse(QByteArrayView(reinterpret_cast<const char *>(bytes.data()),
                                             static_cast<qsizetype>(bytes.size())),result,error);
    } catch (const std::exception &) {
        return false;
    }
}

QImage QrManager::generate(const AccountSummary &row, QByteArrayView secret, QString &error)
{
    auto uri = OtpAuth::encode(row,secret,error);
    if (uri.isEmpty()) return {};
    auto *qr = QRcode_encodeData(static_cast<int>(uri.size()),reinterpret_cast<const unsigned char *>(uri.constData()),
                                 0,QR_ECLEVEL_M);
    clearSensitive(uri);
    error = "Не удалось создать QR.";
    if (!qr) return {};
    const auto wipe = qScopeGuard([&] {
        OPENSSL_cleanse(qr->data,static_cast<size_t>(qr->width*qr->width));
        QRcode_free(qr);
    });
    const int scale = 380/(qr->width+8);
    if (scale<2) return {};
    const int size = (qr->width+8)*scale;
    QImage image(size,size,QImage::Format_Grayscale8);
    if (image.isNull()) return {};
    image.fill(255);
    for (int y=0; y<qr->width; ++y)
        for (int x=0; x<qr->width; ++x)
            if (qr->data[y*qr->width+x]&1)
                for (int i=0; i<scale; ++i)
                    std::fill_n(image.scanLine((y+4)*scale+i)+(x+4)*scale,scale,0);
    error.clear();
    return image;
}
