package com.mar.inc.hmac;

import com.mar.inc.hmac.service.HmacRequestSigner;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

import java.net.URL;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import javax.net.ssl.HttpsURLConnection;

public class Hmac {

    private static final String URL_BASE = "api.veracode.com";

    private static final String URL_PATH
            = "/appsec/v1/applications/";

    private static final String GET = "GET";

    private static final String APP_GUID
            = "8b86411e-65f9-4224-948a-64559c777d10";

    private static final String ACCESS_KEY_ID
            = "abcd1234abcd1234abcd1234abcd1234";

    private static final String SECRET_ACCESS_KEY
            = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    public static void main(String[] args) {

        try {

            final URL applicationsApiUrl
                    = new URL(
                            "https://"
                            + URL_BASE
                            + URL_PATH
                            + APP_GUID
                    );

            final String authorizationHeader
                    = HmacRequestSigner
                            .getVeracodeAuthorizationHeader(
                                    ACCESS_KEY_ID,
                                    SECRET_ACCESS_KEY,
                                    applicationsApiUrl,
                                    GET
                            );

            System.out.println("Authorization:");
            System.out.println(authorizationHeader);

            final HttpsURLConnection connection
                    = (HttpsURLConnection) applicationsApiUrl.openConnection();

            connection.setRequestMethod(GET);

            connection.setRequestProperty(
                    "Authorization",
                    authorizationHeader
            );

            connection.setRequestProperty(
                    "Content-Type",
                    "application/json"
            );

            final int responseCode
                    = connection.getResponseCode();

            System.out.println(
                    "HTTP Response Code: "
                    + responseCode
            );

            InputStream responseStream;

            if (responseCode >= 200 && responseCode < 300) {

                responseStream
                        = connection.getInputStream();

            } else {

                responseStream
                        = connection.getErrorStream();
            }

            readResponse(responseStream);

        } catch (InvalidKeyException
                | NoSuchAlgorithmException
                | IllegalStateException
                | IOException e) {

            e.printStackTrace();
        }
    }

    private static void readResponse(
            InputStream responseInputStream)
            throws IOException {

        if (responseInputStream == null) {

            System.out.println("No response body.");
            return;
        }

        ByteArrayOutputStream outputStream
                = new ByteArrayOutputStream();

        byte[] responseBytes = new byte[16384];

        int bytesRead;

        while ((bytesRead
                = responseInputStream.read(
                        responseBytes,
                        0,
                        responseBytes.length
                )) != -1) {

            outputStream.write(
                    responseBytes,
                    0,
                    bytesRead
            );
        }

        outputStream.flush();

        System.out.println("Response:");
        System.out.println(outputStream);
    }
}
