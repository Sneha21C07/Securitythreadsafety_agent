from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cragent.engine.parsers import strip_comments_and_strings
from cragent.scanner import java_concurrency, java_performance, shared_state

CONCURRENCY_SOURCE = """package demo;

import java.util.*;
import java.util.concurrent.*;

/**
 * Javadoc spanning
 * several lines.
 */
@Service
public class OrderService {
    private final Map<String, Order> cache = new HashMap<>();
    private final Map<String, Order> safe = new ConcurrentHashMap<>();
    private static final ThreadLocal<String> USER = new ThreadLocal<>();
    private volatile int counter;
    private Object lock = new Object();
    @Autowired
    private List<String> injected;

    public void save(Order order) {
        cache.put(order.id(), order);
        counter++;
        synchronized ("orders") { audit(); }
        synchronized (lock) {
            Thread.sleep(100);
        }
        if (!safe.containsKey(order.id())) {
            safe.put(order.id(), order);
        }
        notifyOrder();
        refresh();
    }

    public void waitForIt() throws InterruptedException {
        lock.wait();
        lock.notify();
    }

    @Async
    public void refresh() {
        orders.parallelStream().forEach(o -> results.add(o));
    }
}
"""

PERFORMANCE_SOURCE = """package demo;

public class ReportService {
    private static final ObjectMapper SHARED = new ObjectMapper();

    @Bean
    public RestTemplate restTemplate() { return new RestTemplate(); }

    public String build(List<String> ids) {
        RestTemplate client = new RestTemplate();
        ObjectMapper mapper = new ObjectMapper();
        String csv = "";
        for (String id : ids) {
            Order order = orderRepository.findById(id);
            csv += id;
            if (id.matches("[0-9]+")) {
                log.debug("id " + id);
            }
            while (!ready()) {
                Thread.sleep(50);
            }
        }
        long open = orderRepository.findAll().stream().filter(Order::isOpen).count();
        ExecutorService pool = Executors.newCachedThreadPool();
        return csv;
    }

    @OneToMany(fetch = FetchType.EAGER)
    private List<Item> items;
}
"""


def _scan(module, source: str):
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "src" / "main" / "java" / "Example.java"
        path.parent.mkdir(parents=True)
        path.write_text(source, encoding="utf-8")
        return module.scan_file(str(path))


class StripperTests(unittest.TestCase):
    def test_keeps_line_numbers_through_block_comments_and_strings(self):
        source = 'a();\n/* one\n two */\nString s = "x // y";\nb(); // tail\n'
        cleaned = strip_comments_and_strings(source, "java")
        self.assertEqual(cleaned.count("\n"), source.count("\n"))
        self.assertEqual(len(cleaned), len(source))
        self.assertIn('String s = "      ";', cleaned)
        self.assertNotIn("tail", cleaned)


class JavaConcurrencyTests(unittest.TestCase):
    def test_detects_each_rule_at_the_right_line(self):
        found = {(item["rule"], item["line"]) for item in _scan(java_concurrency, CONCURRENCY_SOURCE)}
        expected = {
            ("singleton_mutable_state", 12),
            ("threadlocal_not_removed", 14),
            ("volatile_compound_update", 22),
            ("lock_on_string_literal", 23),
            ("lock_on_non_final_field", 24),
            ("blocking_while_locked", 25),
            ("non_atomic_check_then_act", 27),
            ("async_self_invocation", 31),
            ("wait_outside_loop", 35),
            ("notify_single_waiter", 36),
            ("parallel_stream_side_effects", 41),
        }
        self.assertTrue(expected.issubset(found), expected - found)
        self.assertNotIn("safe", {item["reason"].split("'")[3] for item in _scan(java_concurrency, CONCURRENCY_SOURCE)
                                  if item["rule"] == "singleton_mutable_state"})

    def test_ignores_test_sources_and_non_singletons(self):
        self.assertEqual(java_concurrency.scan_file("/repo/src/test/java/A.java"), [])
        plain = CONCURRENCY_SOURCE.replace("@Service", "")
        self.assertNotIn("singleton_mutable_state", {item["rule"] for item in _scan(java_concurrency, plain)})


class JavaPerformanceTests(unittest.TestCase):
    def test_detects_each_rule(self):
        found = {(item["rule"], item["line"]) for item in _scan(java_performance, PERFORMANCE_SOURCE)}
        expected = {
            ("http_client_per_call", 10),
            ("heavy_object_per_call", 11),
            ("remote_call_in_loop", 14),
            ("string_concat_in_loop", 15),
            ("regex_compiled_in_loop", 16),
            ("eager_log_formatting", 17),
            ("sleep_polling_loop", 20),
            ("load_all_then_filter", 23),
            ("unbounded_thread_pool", 24),
            ("eager_fetch", 28),
        }
        self.assertTrue(expected.issubset(found), expected - found)

    def test_setup_code_is_not_flagged(self):
        lines = {item["line"] for item in _scan(java_performance, PERFORMANCE_SOURCE)
                 if item["rule"] in ("http_client_per_call", "heavy_object_per_call")}
        self.assertNotIn(4, lines)  # static field initializer
        self.assertNotIn(7, lines)  # @Bean factory method


class SharedStateTests(unittest.TestCase):
    def test_ignores_dto_and_pojo_accessors(self):
        dto_source = """package com.example.query.dto;

public class UserDTO {
    private String accountId;

    public UserDTO(String accountId) { this.accountId = accountId; }
    public String getAccountId() { return accountId; }
    public void setAccountId(String accountId) { this.accountId = accountId; }
    @Override public String toString() { return accountId; }
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            dto_path = Path(temporary) / "src" / "main" / "java" / "com" / "example" / "query" / "dto" / "UserDTO.java"
            dto_path.parent.mkdir(parents=True)
            dto_path.write_text(dto_source, encoding="utf-8")
            self.assertEqual(shared_state.scan_file(str(dto_path)), [])

            plain_pojo = Path(temporary) / "src" / "main" / "java" / "com" / "example" / "AccountInfo.java"
            plain_pojo.write_text(dto_source.replace("UserDTO", "AccountInfo"), encoding="utf-8")
            self.assertEqual(shared_state.scan_file(str(plain_pojo)), [])


if __name__ == "__main__":
    unittest.main()
