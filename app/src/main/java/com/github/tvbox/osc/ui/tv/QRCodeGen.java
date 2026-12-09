package com.github.tvbox.osc.ui.tv;

import android.graphics.Bitmap;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import java.util.HashMap;
import java.util.Map;

/**
 * @author pj567
 * @date :2021/1/5
 * @description:
 */
public class QRCodeGen {
    public static Bitmap generateBitmap(String content, int width, int height, int padding) {
        QRCodeWriter qrCodeWriter = new QRCodeWriter();
        Map<EncodeHintType, Object> hints = new HashMap<>();
        hints.put(EncodeHintType.CHARACTER_SET, "utf-8");
        // zxing 的 MARGIN hint 必须是 Integer，传 String 会在严格校验的 ROM 上抛
        // ClassCastException: java.lang.String cannot be cast to java.lang.Integer，
        // 导致配置地址弹窗（ApiDialog）构造即崩，无法设置本地配置地址。
        hints.put(EncodeHintType.MARGIN, padding);
        try {
            BitMatrix encode = qrCodeWriter.encode(content, BarcodeFormat.QR_CODE, width, height, hints);
            int[] pixels = new int[width * height];
            for (int i = 0; i < height; i++) {
                for (int j = 0; j < width; j++) {
                    if (encode.get(j, i)) {
                        pixels[i * width + j] = 0x00000000;
                    } else {
                        pixels[i * width + j] = 0xffffffff;
                    }
                }
            }
            return Bitmap.createBitmap(pixels, 0, width, width, height, Bitmap.Config.RGB_565);
        } catch (WriterException e) {
            e.printStackTrace();
        }
        return null;
    }

    public static Bitmap generateBitmap(String content, int width, int height) {
        return generateBitmap(content, width, height, 0);
    }
}