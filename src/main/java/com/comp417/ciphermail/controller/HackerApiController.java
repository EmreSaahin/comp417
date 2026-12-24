package com.comp417.ciphermail.controller;

import com.comp417.ciphermail.dto.AttackResultResponse;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.service.HackerAttackService;
import com.comp417.ciphermail.service.TabSessionStore;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/hacker")
public class HackerApiController {

    private final HackerAttackService hackerAttackService;
    private final TabSessionStore sessionStore;

    public HackerApiController(HackerAttackService hackerAttackService, TabSessionStore sessionStore) {
        this.hackerAttackService = hackerAttackService;
        this.sessionStore = sessionStore;
    }

    @PostMapping("/packets/{id}/wrong-key")
    public AttackResultResponse wrongKey(
            @RequestHeader(value = "X-Auth-Token", required = false) String token,
            @PathVariable Long id) {
        return hackerAttackService.attemptWrongKeyDecrypt(requireUser(token), id);
    }

    @PostMapping("/packets/{id}/tamper")
    public AttackResultResponse tamper(
            @RequestHeader(value = "X-Auth-Token", required = false) String token,
            @PathVariable Long id) {
        return hackerAttackService.tamperCiphertext(requireUser(token), id);
    }

    @PostMapping("/packets/{id}/forge")
    public AttackResultResponse forge(
            @RequestHeader(value = "X-Auth-Token", required = false) String token,
            @PathVariable Long id) {
        return hackerAttackService.forgeSignature(requireUser(token), id);
    }

    @PostMapping("/packets/{id}/restore")
    public AttackResultResponse restore(
            @RequestHeader(value = "X-Auth-Token", required = false) String token,
            @PathVariable Long id) {
        return hackerAttackService.restorePacket(requireUser(token), id);
    }

    private SessionUser requireUser(String token) {
        SessionUser user = sessionStore.get(token);
        if (user == null) {
            throw new AuthException("Please sign in first.");
        }
        return user;
    }
}
