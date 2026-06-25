# BÀI 5: Sáng tạo

## Thiết kế Cổng Giải mã Cấu hình Bảo mật

## 1. Ý đồ thiết kế quy trình

Module `SecurityDecryptor` dùng để giải mã mật khẩu cơ sở dữ liệu đã được mã hóa trước đó. Vì đây là dữ liệu nhạy cảm, prompt cần yêu cầu AI không chỉ sinh code giải mã AES mà còn phải xử lý các tình huống lỗi như chuỗi mã hóa rỗng, khóa null, khóa sai hoặc dữ liệu mã hóa không hợp lệ.

Điểm quan trọng là khi ghi log không được in ra mật khẩu gốc, chuỗi mã hóa hoặc secret key. Thay vào đó, log chỉ nên ghi thông tin lỗi tổng quát để tránh rò rỉ dữ liệu nhạy cảm trong hệ thống tài chính.

## 2. Prompt gửi AI

```text
Bạn là Senior Java Security Engineer trong một ứng dụng tài chính.

Hãy viết lớp Java 17 tên SecurityDecryptor có phương thức:

public String decrypt(String encryptedPassword, String secretKey)

Yêu cầu kỹ thuật:
- Sử dụng thuật toán AES.
- Sử dụng thư viện bảo mật mặc định của Java: javax.crypto.
- encryptedPassword là chuỗi Base64 của dữ liệu đã mã hóa.
- secretKey là khóa bí mật dùng để giải mã.
- Dùng AES với SecretKeySpec.
- Không sử dụng thư viện ngoài.

What-if Scenario:
Hãy xử lý các tình huống lỗi sau:
1. encryptedPassword null hoặc rỗng.
2. secretKey null hoặc rỗng.
3. secretKey sai độ dài hoặc không hợp lệ.
4. encryptedPassword không phải Base64 hợp lệ.
5. Sai khóa giải mã gây BadPaddingException.
6. InvalidKeyException khi key không hợp lệ.

Ràng buộc bảo mật:
- Nếu lỗi xảy ra, ném custom exception tên DecryptionException.
- Ghi log bằng @Slf4j.
- Tuyệt đối không log secretKey, encryptedPassword hoặc mật khẩu đã giải mã.
- Log chỉ được ghi thông báo tổng quát như “Decryption failed due to invalid input or key”.

Yêu cầu kiểm thử:
- Viết thêm JUnit 5 test case cho:
  + giải mã thành công.
  + encryptedPassword null.
  + secretKey null.
  + encryptedPassword không phải Base64.
  + secretKey sai.
- Trình bày mã nguồn Java hoàn chỉnh gồm SecurityDecryptor, DecryptionException và test class.
```

## 3. Minh chứng chạy thực tế dạng text log

````markdown
## User

```text
Bạn là Senior Java Security Engineer trong một ứng dụng tài chính.

Hãy viết lớp Java 17 tên SecurityDecryptor có phương thức decrypt(String encryptedPassword, String secretKey), sử dụng AES và javax.crypto. Hãy xử lý các lỗi encryptedPassword null/rỗng, secretKey null/rỗng, key không hợp lệ, Base64 sai, BadPaddingException, InvalidKeyException. Nếu lỗi xảy ra, ném DecryptionException. Ghi log bằng @Slf4j nhưng không được log secretKey, encryptedPassword hoặc mật khẩu đã giải mã. Viết thêm JUnit 5 test case.
```

## AI

### SecurityDecryptor.java

```java
import lombok.extern.slf4j.Slf4j;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.util.Base64;

@Slf4j
public class SecurityDecryptor {

    private static final String AES_ALGORITHM = "AES";

    public String decrypt(String encryptedPassword, String secretKey) {
        validateInput(encryptedPassword, secretKey);

        try {
            byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, AES_ALGORITHM);

            Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, keySpec);

            byte[] encryptedBytes = Base64.getDecoder().decode(encryptedPassword);
            byte[] decryptedBytes = cipher.doFinal(encryptedBytes);

            return new String(decryptedBytes, StandardCharsets.UTF_8);

        } catch (IllegalArgumentException exception) {
            log.error("Decryption failed due to invalid Base64 input");
            throw new DecryptionException("Invalid encrypted password format", exception);

        } catch (InvalidKeyException exception) {
            log.error("Decryption failed due to invalid secret key");
            throw new DecryptionException("Invalid secret key", exception);

        } catch (BadPaddingException exception) {
            log.error("Decryption failed due to invalid input or key");
            throw new DecryptionException("Unable to decrypt password", exception);

        } catch (IllegalBlockSizeException exception) {
            log.error("Decryption failed due to invalid encrypted data block");
            throw new DecryptionException("Invalid encrypted data", exception);

        } catch (Exception exception) {
            log.error("Unexpected decryption error");
            throw new DecryptionException("Unexpected decryption error", exception);
        }
    }

    private void validateInput(String encryptedPassword, String secretKey) {
        if (encryptedPassword == null || encryptedPassword.isBlank()) {
            throw new DecryptionException("Encrypted password must not be null or blank");
        }

        if (secretKey == null || secretKey.isBlank()) {
            throw new DecryptionException("Secret key must not be null or blank");
        }

        int keyLength = secretKey.getBytes(StandardCharsets.UTF_8).length;

        if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
            throw new DecryptionException(
                    "Secret key length must be 16, 24, or 32 bytes for AES"
            );
        }
    }
}
```

### DecryptionException.java

```java
public class DecryptionException extends RuntimeException {

    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}
```

### SecurityDecryptorTest.java

```java
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SecurityDecryptorTest {

    private final SecurityDecryptor securityDecryptor =
            new SecurityDecryptor();

    @Test
    void decrypt_shouldReturnOriginalPassword_whenInputIsValid()
            throws Exception {
        String secretKey = "1234567890123456";
        String originalPassword = "my_database_password";

        String encryptedPassword = encrypt(originalPassword, secretKey);

        String result = securityDecryptor.decrypt(
                encryptedPassword,
                secretKey
        );

        assertEquals(originalPassword, result);
    }

    @Test
    void decrypt_shouldThrowException_whenEncryptedPasswordIsNull() {
        assertThrows(
                DecryptionException.class,
                () -> securityDecryptor.decrypt(
                        null,
                        "1234567890123456"
                )
        );
    }

    @Test
    void decrypt_shouldThrowException_whenSecretKeyIsNull() {
        assertThrows(
                DecryptionException.class,
                () -> securityDecryptor.decrypt(
                        "abc",
                        null
                )
        );
    }

    @Test
    void decrypt_shouldThrowException_whenEncryptedPasswordIsNotBase64() {
        assertThrows(
                DecryptionException.class,
                () -> securityDecryptor.decrypt(
                        "not-base64-data",
                        "1234567890123456"
                )
        );
    }

    @Test
    void decrypt_shouldThrowException_whenSecretKeyIsWrong() throws Exception {
        String correctKey = "1234567890123456";
        String wrongKey = "6543210987654321";

        String encryptedPassword =
                encrypt("my_database_password", correctKey);

        assertThrows(
                DecryptionException.class,
                () -> securityDecryptor.decrypt(
                        encryptedPassword,
                        wrongKey
                )
        );
    }

    private String encrypt(String plainText, String secretKey)
            throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(
                secretKey.getBytes(StandardCharsets.UTF_8),
                "AES"
        );

        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);

        byte[] encryptedBytes = cipher.doFinal(
                plainText.getBytes(StandardCharsets.UTF_8)
        );

        return Base64.getEncoder().encodeToString(encryptedBytes);
    }
}
```

## Nhận xét

Code đã xử lý các lỗi đầu vào, lỗi Base64, lỗi key không hợp lệ và lỗi giải mã sai khóa. Các thông tin nhạy cảm như `secretKey`, `encryptedPassword` và mật khẩu sau giải mã không bị ghi ra log, giúp giảm nguy cơ rò rỉ dữ liệu bảo mật.
````

## 4. Kết luận

Prompt trên giúp AI sinh mã nguồn theo hướng an toàn hơn vì có đủ bối cảnh, ràng buộc bảo mật, kịch bản lỗi What-if và yêu cầu kiểm thử. Với bài toán xử lý mật khẩu cơ sở dữ liệu, việc không log dữ liệu nhạy cảm và ném `DecryptionException` rõ ràng là rất quan trọng để bảo vệ hệ thống.
