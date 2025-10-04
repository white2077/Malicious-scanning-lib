package com.white.utils;

import com.white.model.ScanResult;
import org.apache.pdfbox.cos.*;
import org.apache.pdfbox.pdmodel.PDDocument;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class ScanMaliciousUtils {
    public static boolean process(InputStream rawIn) throws Exception {
        // Bước 1: Peek header để xem có phải PDF không
        // Đọc một lượng nhỏ, nếu không phải PDF -> ghép lại và chuyển sang logic chính
        PushbackInputStream in = new PushbackInputStream(rawIn, 16);
        byte[] header = new byte[8];
        int n = in.read(header);
        if (n > 0) in.unread(header, 0, n); // đẩy lại để không mất dữ liệu của logic chính

        boolean isPdf = n >= 5 && header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F' && header[4] == '-';
        if (!isPdf) {
            // Không phải PDF -> chạy logic chính (mock), giữ streaming
            return true;
        }

        // Là PDF: vừa scan byte-level vừa copy sang file tạm để có thể dùng cho PDFBox
        File temp = Files.createTempFile("pdf_guard_", ".pdf").toFile();
        temp.deleteOnExit();

        ScanResult scan = scanPdfToTempAndDetect(in, temp);

        // Bước 2: Quyết định theo kết quả scan byte-level
        if (scan.foundJS || scan.foundJavaScript) {
            throw new IllegalStateException("Blocked: Found /JS or /JavaScript in PDF bytes (step 2).");
        }

        if (!scan.foundFilter) {
            // Không thấy /Filter -> xử lý bình thường logic chính
            try (InputStream fin = new BufferedInputStream(new FileInputStream(temp))) {
                return true; // mock
            } finally {
                safeDelete(temp);
            }
        }

        // Bước 3: Đã thấy /Filter nhưng không thấy /JS|/JavaScript ở raw text -> kiểm tra bằng PDFBox
        boolean hasJsByPdfBox = detectJavaScriptWithPdfBox(temp);
        if (hasJsByPdfBox) {
            safeDelete(temp);
            throw new IllegalStateException("Blocked: Found JavaScript via PDFBox (step 3).");
        }

        // Không có JavaScript -> xử lý bình thường logic chính
        try (InputStream fin = new BufferedInputStream(new FileInputStream(temp))) {
            return true;
        } finally {
            safeDelete(temp);
        }
    }

    /**
     * Đọc toàn bộ stream vào file tạm theo dạng streaming, đồng thời scan token:
     * "/JS", "/JavaScript", "/Filter"
     * Tránh đọc toàn bộ vào RAM; dùng cửa sổ trượt nhỏ để bắt token cross-chunk.
     */
    private static ScanResult scanPdfToTempAndDetect(InputStream in, File tempFile) throws IOException {
        final byte[] TOKEN_JS = "/JS ".getBytes(StandardCharsets.US_ASCII);
        final byte[] TOKEN_JAVASCRIPT = "/JavaScript".getBytes(StandardCharsets.US_ASCII);
        final byte[] TOKEN_FILTER = "/Filter".getBytes(StandardCharsets.US_ASCII);

        ScanResult res = new ScanResult();

        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(tempFile))) {
            byte[] buf = new byte[64 * 1024];          // buffer lớn để tốc độ cao
            byte[] tail = new byte[32];                // đuôi từ chunk trước để bắt token bị cắt đôi
            int tailLen = 0;

            int read;
            while ((read = in.read(buf)) != -1) {
                // Ghi ra file tạm
                out.write(buf, 0, read);

                // Ghép tail + chunk hiện tại để scan
                // Đảm bảo không copy mảng lớn: chỉ dán trước tailLen bytes
                int scanLen = tailLen + read;
                byte[] scanWindow = new byte[scanLen];
                if (tailLen > 0) System.arraycopy(tail, 0, scanWindow, 0, tailLen);
                System.arraycopy(buf, 0, scanWindow, tailLen, read);

                // Scan 3 token
                if (!res.foundJS && indexOf(scanWindow, TOKEN_JS) >= 0) res.foundJS = true;
                if (!res.foundJavaScript && indexOf(scanWindow, TOKEN_JAVASCRIPT) >= 0) res.foundJavaScript = true;
                if (!res.foundFilter && indexOf(scanWindow, TOKEN_FILTER) >= 0) res.foundFilter = true;

                // Cập nhật tail: lấy max độ dài token - 1 ký tự cuối cùng
                tailLen = Math.min(tail.length, Math.min(scanWindow.length, Math.max(Math.max(TOKEN_JS.length, TOKEN_JAVASCRIPT.length), TOKEN_FILTER.length) - 1));
                if (tailLen > 0) {
                    System.arraycopy(scanWindow, scanWindow.length - tailLen, tail, 0, tailLen);
                }
            }
            out.flush();
        }

        return res;
    }

    /**
     * Tìm vị trí con trỏ đầu tiên của token trong mảng data (thuần túy, tránh regex).
     */
    private static int indexOf(byte[] data, byte[] token) {
        if (token.length == 0 || data.length < token.length) return -1;
        // BM/KMP thì nhanh hơn, nhưng với token ngắn thế này, vòng lặp đơn giản là đủ.
        outer:
        for (int i = 0; i <= data.length - token.length; i++) {
            for (int j = 0; j < token.length; j++) {
                if (data[i + j] != token[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    // ======= Step 3: Deep check by PDFBox =======

    /**
     * Dùng PDFBox đọc file và kiểm tra mọi COSObject:
     * - Nếu dict có /S /JavaScript -> FOUND
     * - Nếu có khóa /JS (string hoặc stream) -> FOUND
     */
    private static boolean detectJavaScriptWithPdfBox(File pdfFile) {
        try (PDDocument doc = PDDocument.load(pdfFile)) {
            COSDocument cos = doc.getDocument();
            COSName S = COSName.getPDFName("S");
            COSName JavaScript = COSName.getPDFName("JavaScript");
            COSName JS = COSName.getPDFName("JS");

            for (COSObject co : cos.getObjects()) {
                COSBase base = co.getObject();
                if (!(base instanceof COSDictionary)) continue;
                COSDictionary dict = (COSDictionary) base;

                // /S /JavaScript ?
                COSBase sVal = dict.getDictionaryObject(S);
                if (sVal instanceof COSName && sVal.equals(JavaScript)) {
                    return true;
                }

                // Có khóa /JS ?
                if (dict.containsKey(JS)) {
                    COSBase jsVal = dict.getDictionaryObject(JS);
                    if (jsVal instanceof COSString) {
                        String js = ((COSString) jsVal).getString();
                        if (!isNullOrEmpty(js)) return true;
                    } else if (jsVal instanceof COSStream) {
                        // Nếu là stream, coi như có JS (nội dung có thể bị nén/mã hóa)
                        // PDFBox sẽ tự giải khi createInputStream(), nhưng không cần đọc để xác nhận.
                        return true;
                    } else {
                        // Một số edge case: indirect reference v.v.
                        // PDFBox đã resolve getDictionaryObject, nên nếu tới đây không phải string/stream,
                        // vẫn coi là suspicious.
                        return true;
                    }
                }
            }
            return false;
        } catch (Exception e) {
            // Nếu lỗi parse PDF, tùy policy: có thể FAIL-CLOSED (block) hoặc FAIL-OPEN.
            // Ở đây chọn FAIL-CLOSED để an toàn.
            return true;
        }
    }

    // ======= Helpers =======

    private static void safeDelete(File f) {
        try {
            if (f != null) f.delete();
        } catch (Exception ignored) {
        }
    }

    private static boolean isNullOrEmpty(String s) {
        return s == null || s.isEmpty();
    }
}
