package org.t246osslab.easybuggy4sb.vulnerabilities;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.List;
import java.util.Locale;

import javax.servlet.http.HttpServletRequest;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;
import org.springframework.context.MessageSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.web.servlet.ModelAndView;
import org.t246osslab.easybuggy4sb.core.model.User;

/**
 * Verifies that user input is bound as query parameters (not concatenated into SQL).
 */
@RunWith(MockitoJUnitRunner.Silent.class)
public class SQLInjectionControllerTest {

    @Mock
    private JdbcTemplate jdbcTemplate;

    @Mock
    private MessageSource msg;

    @Mock
    private HttpServletRequest req;

    @InjectMocks
    private SQLInjectionController controller;

    @SuppressWarnings("unchecked")
    @Test
    public void injectionPayloadIsBoundAsParameterNotConcatenated() {
        String payload = "' OR '1'='1";
        String password = "password123";
        User user = new User();
        user.setName("admin");
        when(jdbcTemplate.query(any(String.class), any(RowMapper.class), any(Object[].class)))
                .thenReturn(Collections.singletonList(user));

        ModelAndView mav = controller.process(payload, password, new ModelAndView(), req, Locale.ENGLISH);

        ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate).query(sqlCaptor.capture(), any(RowMapper.class), eq(payload), eq(password));
        String sql = sqlCaptor.getValue();
        assertFalse("User input must not be embedded in SQL", sql.contains(payload));
        assertFalse("User input must not be embedded in SQL", sql.contains(password));
        assertEquals(2, sql.length() - sql.replace("?", "").length());

        List<User> users = (List<User>) mav.getModel().get("userList");
        assertNotNull(users);
        assertTrue(users.size() == 1);
    }

    @SuppressWarnings("unchecked")
    @Test
    public void blankNameDoesNotQueryDatabase() {
        when(req.getMethod()).thenReturn("GET");

        controller.process("   ", "password123", new ModelAndView(), req, Locale.ENGLISH);

        verify(jdbcTemplate, never()).query(any(String.class), any(RowMapper.class), any(Object[].class));
    }
}
