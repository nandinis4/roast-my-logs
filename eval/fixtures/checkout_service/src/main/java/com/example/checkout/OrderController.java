package com.example.checkout;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import io.opentelemetry.api.trace.Tracer;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderController {
    private static final Logger log = LoggerFactory.getLogger(OrderController.class);

    @GetMapping("/orders/{id}")
    public String getOrder(String id) {
        log.info("Entering getOrder handler");
        log.info("Order total calculated for customer checkout");
        log.info("Response sent to client");
        return "ok";
    }
}
