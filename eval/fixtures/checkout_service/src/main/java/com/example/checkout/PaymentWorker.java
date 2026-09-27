package com.example.checkout;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class PaymentWorker {
    private static final Logger log = LoggerFactory.getLogger(PaymentWorker.class);

    public void chargeCard(String cardToken) {
        log.info("Starting payment authorization");
        log.info("Using static config value: RETRY_LIMIT constant");
        log.warn("Payment provider returned a soft decline, will retry");
    }
}
