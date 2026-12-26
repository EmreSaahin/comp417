package com.comp417.ciphermail.controller;

import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.model.User;
import com.comp417.ciphermail.model.UserRole;
import com.comp417.ciphermail.service.AuthService;
import com.comp417.ciphermail.service.TabSessionStore;
import java.util.List;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AuthPageController {

    private final AuthService authService;
    private final TabSessionStore sessionStore;

    public AuthPageController(AuthService authService, TabSessionStore sessionStore) {
        this.authService = authService;
        this.sessionStore = sessionStore;
    }

    @GetMapping("/")
    public String root() {
        return "redirect:/login";
    }

    @GetMapping("/login")
    public String loginPage() {
        return "login";
    }

    @PostMapping("/login")
    public String handleLogin(@RequestParam String email,
                              @RequestParam String password,
                              RedirectAttributes redirectAttributes) {
        try {
            SessionUser user = authService.login(email, password);
            String token = sessionStore.create(user);
            return "redirect:/home?token=" + token;
        } catch (AuthException ex) {
            redirectAttributes.addFlashAttribute("error", ex.getMessage());
            return "redirect:/login";
        }
    }

    @GetMapping("/register")
    public String registerPage() {
        return "register";
    }

    @PostMapping("/register")
    public String handleRegister(@RequestParam String fullName,
                                 @RequestParam String email,
                                 @RequestParam String password,
                                 @RequestParam String confirmPassword,
                                 RedirectAttributes redirectAttributes) {
        try {
            authService.register(fullName, email, password, confirmPassword, UserRole.USER);
            redirectAttributes.addFlashAttribute("success", "Account created! Please sign in.");
            return "redirect:/login";
        } catch (AuthException ex) {
            redirectAttributes.addFlashAttribute("error", ex.getMessage());
            return "redirect:/register";
        }
    }

    @GetMapping("/home")
    public String homePage(@RequestParam(required = false) String token, Model model) {
        SessionUser currentUser = sessionStore.get(token);
        if (currentUser == null) {
            return "redirect:/login";
        }

        List<User> allUsers = authService.listStandardUsers();
        List<User> otherUsers = allUsers.stream()
                .filter(u -> !u.getId().equals(currentUser.id()))
                .toList();

        User leftAgent;
        User rightAgent;
        String activeAgent;

        if (currentUser.isHacker()) {
            activeAgent = "eve";
            leftAgent = allUsers.size() > 0 ? allUsers.get(0) : null;
            rightAgent = allUsers.size() > 1 ? allUsers.get(1) : null;
        } else {
            activeAgent = "left";
            leftAgent = allUsers.stream()
                    .filter(u -> u.getId().equals(currentUser.id()))
                    .findFirst()
                    .orElse(null);
            rightAgent = otherUsers.isEmpty() ? null : otherUsers.get(0);
        }

        model.addAttribute("sessionToken", token);
        model.addAttribute("currentUser", currentUser);
        model.addAttribute("activeAgent", activeAgent);
        model.addAttribute("leftAgent", leftAgent);
        model.addAttribute("rightAgent", rightAgent);
        model.addAttribute("leftOnline", leftAgent != null && sessionStore.isOnline(leftAgent.getEmail()));
        model.addAttribute("rightOnline", rightAgent != null && sessionStore.isOnline(rightAgent.getEmail()));
        model.addAttribute("eveOnline", sessionStore.isOnline("hacker@ciphermail.com"));
        model.addAttribute("otherUsers", otherUsers);
        return "home";
    }

    @PostMapping("/logout")
    public String logout(@RequestParam(required = false) String token) {
        sessionStore.remove(token);
        return "redirect:/login";
    }
}
