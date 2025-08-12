package org.apache.doris.flink.tools.cdc.custom;

import org.apache.flink.configuration.Configuration;

import org.apache.doris.flink.tools.cdc.custom.options.EncryptionOptions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * @author aaron
 * @version v1.0 @Description TODO
 * @createTime 2025/8/7 下午5:21 @Update [00] 2025/8/7 aaron 初始创建
 */
public class RuleParser implements Serializable {

    private static final Logger LOG = LoggerFactory.getLogger(RuleParser.class);
    // 支持的加密算法
    private static final String[] SUPPORTED_ENCRYPT_ALGORITHMS = {"sm4", "sm3", "md5", "sha256"};
    // 支持的解密算法
    private static final String[] SUPPORTED_DECRYPT_ALGORITHMS = {"sm4"};

    // 规则解析正则表达式
    private static final Pattern RULE_PATTERN = Pattern.compile("^([^=]+)=([^(]+)\\(([^)]*)\\)$");

    // 解密部分解析正则表达式
    private static final Pattern DECRYPT_PATTERN =
            Pattern.compile("^([^(]+)\\(([^)]+)\\)(?:,([^,]+))?$");

    /**
     * 解析表级别的加密规则
     *
     * @param config
     * @return 表级别的加密规则映射
     */
    public static Map<String, Map<String, Rule>> parserTableRules(Configuration config) {
        // 从config中按照key的前缀获取配置，前缀为EncryptionOption.ENCRYPTION_RULES
        Map<String, String> configMap = config.toMap();
        Map<String, Map<String, Rule>> tableRuleMap = new HashMap<>();
        // key为固定前缀加上一个标识符，该标识符可以是表名也可以是其他字符串，比如encryption.rules.merchant_info
        // value为加密规则字符串，分为两段，第一段为表名，可以是正则表达式，用来处理分表问题，第二段是字段规则
        // 字段规则为字段名=加密算法([解密算法(密钥)],密钥)，多个字段规则之间用分号隔开
        for (String key : configMap.keySet()) {
            if (key.startsWith(EncryptionOptions.ENCRYPTION_RULES.key())) {
                LOG.info("{}={}", key, configMap.get(key));
                String value = configMap.get(key).trim();
                String[] tableAndRules = value.split("=", 3);
                if (tableAndRules.length != 3) {
                    throw new RuntimeException(
                            "加密规则配置错误，格式为：sm4_de_algorithm=table_name=field_name=encrypt_algorithm([decrypt_algorithm(key)],key);field_name=encrypt_algorithm([decrypt_algorithm(key)],key)");
                }
                String tableName = tableAndRules[1].trim();
                String fieldRules = tableAndRules[2].trim();
                LOG.info("tableName={},fieldRules={}", tableName, fieldRules);
                if (fieldRules.isEmpty()) {
                    throw new RuntimeException(
                            "加密规则配置错误，格式为：sm4_de_algorithm=table_name=field_name=encrypt_algorithm([decrypt_algorithm(key)],key);field_name=encrypt_algorithm([decrypt_algorithm(key)],key)");
                }
                Map<String, Rule> rules = parseRules(fieldRules);
                LOG.info("rules={}", rules);
                tableRuleMap.put(tableName, rules);
            }
        }
        return tableRuleMap;
    }

    public static Map<String, String> parserTableDecryptAlgorithmRules(Configuration config) {
        // 从config中按照key的前缀获取配置，前缀为EncryptionOption.ENCRYPTION_RULES
        Map<String, String> configMap = config.toMap();
        Map<String, String> tableAlgorithmMap = new HashMap<>();
        // key为固定前缀加上一个标识符，该标识符可以是表名也可以是其他字符串，比如encryption.rules.merchant_info
        // value为加密规则字符串，分为两段，第一段为表名，可以是正则表达式，用来处理分表问题，第二段是字段规则
        // 字段规则为字段名=加密算法([解密算法(密钥)],密钥)，多个字段规则之间用分号隔开
        for (String key : configMap.keySet()) {
            if (key.startsWith(EncryptionOptions.ENCRYPTION_RULES.key())) {
                LOG.info("{}={}", key, configMap.get(key));
                String value = configMap.get(key).trim();
                String[] tableAndRules = value.split("=", 3);
                if (tableAndRules.length != 3) {
                    throw new RuntimeException(
                            "加密规则配置错误，格式为：sm4_de_algorithm=table_name=field_name=encrypt_algorithm([decrypt_algorithm(key)],key);field_name=encrypt_algorithm([decrypt_algorithm(key)],key)");
                }
                String tableName = tableAndRules[1].trim();
                String algorithm = tableAndRules[0].trim();
                LOG.info("tableName={},sm4_de_algorithm={}", tableName, algorithm);
                if (algorithm.isEmpty()) {
                    throw new RuntimeException(
                            "加密规则配置错误，格式为：sm4_de_algorithm=table_name=field_name=encrypt_algorithm([decrypt_algorithm(key)],key);field_name=encrypt_algorithm([decrypt_algorithm(key)],key)");
                }
                tableAlgorithmMap.put(tableName, algorithm);
            }
        }
        return tableAlgorithmMap;
    }

    public static Map<String, Rule> parseRules(String ruleString) {
        LOG.info("ruleString={}", ruleString);
        if (ruleString == null || ruleString.trim().isEmpty()) {
            return new HashMap<>();
        }

        Map<String, Rule> rules = new HashMap<>();
        String[] ruleArray = ruleString.split("\\|");
        LOG.info("ruleArray.length={}", ruleArray.length);
        for (String ruleStr : ruleArray) {
            ruleStr = ruleStr.trim();
            if (ruleStr.isEmpty()) {
                continue;
            }
            try {
                LOG.info("ruleStr={}", ruleStr);
                Rule rule = parseSingleRule(ruleStr);
                LOG.info("rule={}", rule);
                rules.put(rule.getFieldName(), rule);
            } catch (Exception e) {
                LOG.error("解析规则失败: {}, 错误: {}", ruleStr, e.getMessage());
            }
        }

        return rules;
    }

    private static Rule parseSingleRule(String ruleStr) {
        // 1. 找到第一个 '='
        int eqIdx = ruleStr.indexOf('=');
        if (eqIdx < 0) {
            throw new IllegalArgumentException("规则格式错误: " + ruleStr);
        }
        String fieldName = ruleStr.substring(0, eqIdx).trim();
        String rest = ruleStr.substring(eqIdx + 1).trim();

        // 2. 找到第一个 '(' 和最后一个 ')'
        int lparenIdx = rest.indexOf('(');
        int rparenIdx = rest.lastIndexOf(')');
        if (lparenIdx < 0 || rparenIdx < 0 || rparenIdx <= lparenIdx) {
            throw new IllegalArgumentException("规则格式错误: " + ruleStr);
        }
        String algorithm = rest.substring(0, lparenIdx).trim();
        String params = rest.substring(lparenIdx + 1, rparenIdx).trim();

        // 验证加密算法
        if (!isValidEncryptAlgorithm(algorithm)) {
            throw new IllegalArgumentException("不支持的加密算法: " + algorithm);
        }

        Rule rule = new Rule();
        rule.setFieldName(fieldName);
        rule.setEncryptAlgorithm(algorithm);

        // 解析参数部分
        if (!params.isEmpty()) {
            parseRuleParams(rule, params);
        } else {
            // 如果没有参数，检查是否为sm4算法
            if ("sm4".equals(algorithm)) {
                throw new IllegalArgumentException("sm4算法必须指定加密密钥别名");
            }
        }

        return rule;
    }

    private static void parseRuleParams(Rule rule, String params) {
        String encryptAlgorithm = rule.getEncryptAlgorithm();
        if ("sm4".equals(encryptAlgorithm)) {
            // sm4 作为加密算法时
            if (params.contains(",")) {
                // 解密部分,加密密钥别名
                String[] parts = params.split(",", 2);
                String decryptPart = parts[0].trim();
                String encryptKeyAlias = parts[1].trim();
                if (encryptKeyAlias.isEmpty()) {
                    throw new IllegalArgumentException("sm4算法必须指定加密密钥别名");
                }
                parseDecryptPart(rule, decryptPart);
                rule.setEncryptKeyAlias(encryptKeyAlias);
            } else if (params.contains("(") && params.contains(")")) {
                // 只写了解密部分，不允许
                throw new IllegalArgumentException("sm4算法必须指定加密密钥别名，不能只写解密部分");
            } else {
                // 只有加密密钥别名
                if (params.isEmpty()) {
                    throw new IllegalArgumentException("sm4算法必须指定加密密钥别名");
                }
                rule.setEncryptKeyAlias(params);
            }
        } else {
            // 其他加密算法（md5/sm3/sha256）
            if (params.isEmpty()) {
                // 参数为空，合法
                return;
            }
            if (params.contains("(") && params.contains(")")) {
                // 只有解密部分，需校验是否合法
                try {
                    parseDecryptPart(rule, params);
                } catch (Exception e) {
                    throw new IllegalArgumentException("参数不是合法的解密算法(解密密钥别名)结构: " + params);
                }
            } else {
                // 非法参数
                throw new IllegalArgumentException(
                        "加密算法为md5/sm3/sha256时，参数只能为空或为合法的解密算法(解密密钥别名)结构: " + params);
            }
        }
    }

    private static void parseDecryptPart(Rule rule, String decryptPart) {
        Matcher matcher = DECRYPT_PATTERN.matcher(decryptPart);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("解密部分格式错误: " + decryptPart);
        }

        String decryptAlgorithm = matcher.group(1).trim();
        String decryptKeyAlias = matcher.group(2).trim();

        // 验证解密算法
        if (!isValidDecryptAlgorithm(decryptAlgorithm)) {
            throw new IllegalArgumentException("不支持的解密算法: " + decryptAlgorithm);
        }

        rule.setDecryptAlgorithm(decryptAlgorithm);
        rule.setDecryptKeyAlias(decryptKeyAlias);
    }

    private static boolean isValidEncryptAlgorithm(String algorithm) {
        for (String supported : SUPPORTED_ENCRYPT_ALGORITHMS) {
            if (supported.equals(algorithm)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidDecryptAlgorithm(String algorithm) {
        for (String supported : SUPPORTED_DECRYPT_ALGORITHMS) {
            if (supported.equals(algorithm)) {
                return true;
            }
        }
        return false;
    }

    public static class Rule implements Serializable {
        private String fieldName;
        private String encryptAlgorithm;
        private String encryptKeyAlias;
        private String decryptAlgorithm;
        private String decryptKeyAlias;

        public String getFieldName() {
            return fieldName;
        }

        public void setFieldName(String fieldName) {
            this.fieldName = fieldName;
        }

        public String getEncryptAlgorithm() {
            return encryptAlgorithm;
        }

        public void setEncryptAlgorithm(String encryptAlgorithm) {
            this.encryptAlgorithm = encryptAlgorithm;
        }

        public String getEncryptKeyAlias() {
            return encryptKeyAlias;
        }

        public void setEncryptKeyAlias(String encryptKeyAlias) {
            this.encryptKeyAlias = encryptKeyAlias;
        }

        public String getDecryptAlgorithm() {
            return decryptAlgorithm;
        }

        public void setDecryptAlgorithm(String decryptAlgorithm) {
            this.decryptAlgorithm = decryptAlgorithm;
        }

        public String getDecryptKeyAlias() {
            return decryptKeyAlias;
        }

        public void setDecryptKeyAlias(String decryptKeyAlias) {
            this.decryptKeyAlias = decryptKeyAlias;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("Rule{fieldName='").append(fieldName).append("'");
            sb.append(", encryptAlgorithm='").append(encryptAlgorithm).append("'");
            if (encryptKeyAlias != null) {
                sb.append(", encryptKeyAlias='").append(encryptKeyAlias).append("'");
            }
            if (decryptAlgorithm != null) {
                sb.append(", decryptAlgorithm='").append(decryptAlgorithm).append("'");
            }
            if (decryptKeyAlias != null) {
                sb.append(", decryptKeyAlias='").append(decryptKeyAlias).append("'");
            }
            sb.append("}");
            return sb.toString();
        }
    }
}
