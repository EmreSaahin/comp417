package com.comp417.ciphermail.controller;

import com.comp417.ciphermail.dto.AgentStatusResponse;
import com.comp417.ciphermail.dto.DecryptedEmailResponse;
import com.comp417.ciphermail.dto.InboxItemResponse;
import com.comp417.ciphermail.dto.LiveChannelResponse;
import com.comp417.ciphermail.dto.SendEmailRequest;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.service.AuthService;
import com.comp417.ciphermail.service.EmailService;
import com.comp417.ciphermail.service.TabSessionStore;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class EmailApiController {

    private final EmailService emailService;
    private final AuthService authService;
    private final TabSessionStore sessionStore;

    public EmailApiController(EmailService emailService,
                              AuthService authService,
                              TabSessionStore sessionStore) {
        this.emailService = emailService;
        this.authService = authService;
        this.sessionStore = sessionStore;
    }

    @PostMapping("/emails")
    public LiveChannelResponse sendEmail(
            @RequestHeader(value = "X-Auth-Token", required = false) String token,
            @RequestBody SendEmailRequest request) {
        return emailService.sendEmail(requireUser(token), request);
    }

    @GetMapping("/channel/live")
    public LiveChannelResponse liveChannel(
            @RequestHeader(value = "X-Auth-Token", required = false) String token) {
        return emailService.getLiveChannel(requireUser(token));
    }

    @GetMapping("/users/agents")
    public List<AgentStatusResponse> listAgents(
            @RequestHeader(value = "X-Auth-Token", required = false) String token) {
        SessionUser viewer = requireUser(token);
        Set<String> onlineEmails = sessionStore.getOnlineEmails();
        return authService.listStandardUsers().stream()
                .filter(u -> !u.getId().equals(viewer.id()))
                .map(u -> new AgentStatusResponse(
                        u.getId(),
                        u.getFullName(),
                        u.getEmail(),
                        onlineEmails.contains(u.getEmail())
                ))
                .sorted(Comparator.comparing(AgentStatusResponse::online).reversed()
                        .thenComparing(AgentStatusResponse::fullName, String.CASE_INSENSITIVE_ORDER))
                .toList();
    }

    @GetMapping("/emails/inbox")
    public List<InboxItemResponse> inbox(
            @RequestHeader(value = "X-Auth-Token", required = false) String token) {
        return emailService.listInbox(requireUser(token));
    }

    @GetMapping("/emails/{id}")
    public DecryptedEmailResponse openEmail(
            @RequestHeader(value = "X-Auth-Token", required = false) String token,
            @PathVariable Long id) {
        return emailService.openAndVerifyEmail(requireUser(token), id);
    }

    private SessionUser requireUser(String token) {
        SessionUser user = sessionStore.get(token);
        if (user == null) {
            throw new AuthException("Please sign in first.");
        }
        return user;
    }
}
