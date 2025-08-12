package org.apache.doris.flink.tools.cdc.custom.function;

import org.apache.flink.api.common.functions.RichMapFunction;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.hash.Hasher;
import com.google.common.hash.Hashing;
import com.lakala.bigdata.di.flink.cdc.encryption.SM4GCMUtils;
import com.lakala.crypto.util.SM3Util;
import org.apache.doris.flink.tools.cdc.custom.RuleParser;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.*;

/**
 * @author aaron
 * @version v1.0 @Description TODO
 * @createTime 2025/8/6 下午12:03 @Update [00] 2025/8/6 aaron 初始创建
 */
public class EncryptionMapFunction extends RichMapFunction<String, String> {
    // 由于公司提供了多种加解密算法，所以可以为每张表提供一个解密算法，共三个。key是正则表达式
    private final Map<String, String> tableAlgorithmConfigMap;
    // 由于公司提供了多种加解密算法，所以可以为每张表提供一个解密算法，共三个。key是表名
    private final Map<String, String> tableAlgorithmMap;
    // 每个表、每个字段的加解密规则，第一层map的key可能是正则表达式
    private final Map<String, Map<String, RuleParser.Rule>> tableRuleConfigMap;
    // 每个表、每个字段的加解密规则，第一层map的key是表名，在实际处理中优先使用这个map
    private final Map<String, Map<String, RuleParser.Rule>> tableRuleMap;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final SM4GCMUtils sm4GCMUtils;
    /**
     * 加密函数规则，例如 每张表的规则： 1. 规则之间用分号隔开 2. 每个规则的格式为：field1=加密算法([解密算法(解密密钥别名),][加密密钥别名]) 3.
     * 加密算法支持sm4、sm3、md5、sha256 4. 解密算法支持sm4 5. 加密算法或解密算法为sm4时，必须传递加密密钥别名或解密密钥别名 6.
     * 可以不配置[解密算法(解密密钥别名),]，但必须配置加密算法
     *
     * @param tableRuleConfigMap
     * @param tableAlgorithmConfigMap 每个表的解密算法，key是正则表达式
     */
    public EncryptionMapFunction(
            Map<String, Map<String, RuleParser.Rule>> tableRuleConfigMap,
            Map<String, String> tableAlgorithmConfigMap) {
        // 解析规则，并将规则存放在类变量中
        this.tableAlgorithmConfigMap = tableAlgorithmConfigMap;
        this.tableAlgorithmMap = new HashMap<>();
        this.tableRuleConfigMap = tableRuleConfigMap;
        this.tableRuleMap = new HashMap<>();
        // Prevent loss of decimal data precision
        JsonNodeFactory jsonNodeFactory = JsonNodeFactory.withExactBigDecimals(true);
        objectMapper.configure(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS, true);
        objectMapper.configure(JsonGenerator.Feature.WRITE_BIGDECIMAL_AS_PLAIN, true);
        objectMapper.setNodeFactory(jsonNodeFactory);

        this.sm4GCMUtils = new SM4GCMUtils();
    }

    private Map<String, RuleParser.Rule> getTableRuleMap(String table) {
        table = table.trim();
        if (tableRuleMap.get(table) != null) {
            return tableRuleMap.get(table);
        }
        Set<String> keySet = tableRuleConfigMap.keySet();
        for (String key : keySet) {
            Pattern pattern = Pattern.compile(key);
            Matcher matcher = pattern.matcher(table);
            if (matcher.find()) {
                System.out.println("table: " + table + " key: " + key);
                tableRuleMap.put(table, tableRuleConfigMap.get(key));
                break;
            }
        }

        return tableRuleMap.get(table);
    }

    private String getTableDecryptAlgorithm(String table) {
        table = table.trim();
        if (tableAlgorithmMap.get(table) != null) {
            return tableAlgorithmMap.get(table);
        }
        Set<String> keySet = tableAlgorithmConfigMap.keySet();
        for (String key : keySet) {
            Pattern pattern = Pattern.compile(key);
            Matcher matcher = pattern.matcher(table);
            if (matcher.find()) {
                System.out.println("table: " + table + " key: " + key);
                tableAlgorithmMap.put(table, tableAlgorithmConfigMap.get(key));
                break;
            }
        }

        return tableAlgorithmMap.get(table);
    }

    public String map(String value) throws Exception {
        //        final String plainText = sm4GCMUtils.decrypt_GCM(v, buCipherAlias);
        //        v = sm4GCMUtils.encrypt_GCM(plainText, myCipherAlias);
        JsonNode recordRoot = objectMapper.readValue(value, JsonNode.class);
        // 提取表名
        String table = extractTable(recordRoot);
        // 根据表名获取加密规则
        Map<String, RuleParser.Rule> ruleMap = getTableRuleMap(table);

        if (ruleMap == null || ruleMap.isEmpty()) { // 当前表未配置加密规则
            return value;
        }

        Map<String, Object> beforeRow = extractBeforeRow(recordRoot);
        Map<String, Object> afterRow = extractAfterRow(recordRoot);
        // 循环加密规则，根据规则加密字段
        for (Map.Entry<String, RuleParser.Rule> entry : ruleMap.entrySet()) {
            String fieldName = entry.getKey();
            RuleParser.Rule rule = entry.getValue();
            // 依次处理beforeRow和afterRow
            beforeRow = processRow(table, beforeRow, fieldName, rule);
            afterRow = processRow(table, afterRow, fieldName, rule);
        }
        // recordRoot
        if (recordRoot.isObject()) {
            ((ObjectNode) recordRoot).put("before", objectMapper.valueToTree(beforeRow));
            ((ObjectNode) recordRoot).put("after", objectMapper.valueToTree(afterRow));
        }
        return objectMapper.writeValueAsString(recordRoot);
    }

    protected String extractTable(JsonNode record) {
        return extractJsonNode(record.get("source"), "table");
    }

    protected String extractJsonNode(JsonNode record, String key) {
        return record != null && record.get(key) != null && !(record.get(key) instanceof NullNode)
                ? record.get(key).asText()
                : null;
    }

    private Map<String, Object> processRow(
            String table, Map<String, Object> row, String fieldName, RuleParser.Rule rule) {
        if (row.containsKey(fieldName)) {
            Object fieldValue = row.get(fieldName);
            if (fieldValue != null) {
                // 判断Rule中是否有解密配置，如果有则先解密，否则按照加密规则加密
                if (rule.getDecryptAlgorithm() != null && rule.getDecryptKeyAlias() != null) {
                    String decryptedValue = decryptValue(table, fieldValue.toString(), rule);
                    fieldValue = decryptedValue;
                }
                String encryptedValue = encryptValue(fieldValue.toString(), rule);
                row.put(fieldName, encryptedValue);
            }
        }
        return row;
    }

    private String encryptValue(String string, RuleParser.Rule rule) {
        if (rule == null) {
            throw new RuntimeException("rule is null");
        }
        if (rule.getEncryptAlgorithm() == null) {
            throw new RuntimeException("encryptAlgorithm is null");
        }
        switch (rule.getEncryptAlgorithm()) {
            case "sm4":
                return sm4GCMUtils.encrypt_GCM(string, rule.getEncryptKeyAlias());
            case "sm3":
                return SM3Util.hash(string);
            case "md5":
                return getMD5Hash(string);
            case "sha256":
                return getSHA256Hash(string);
            default:
                throw new RuntimeException("encryptAlgorithm is not support");
        }
    }

    private String getMD5Hash(String str) {
        Hasher hasher = Hashing.md5().newHasher();
        hasher.putString(str, StandardCharsets.UTF_8);
        return hasher.hash().toString();
    }

    private String getSHA256Hash(String str) {
        Hasher hasher = Hashing.sha256().newHasher();
        hasher.putString(str, StandardCharsets.UTF_8);
        return hasher.hash().toString();
    }

    private String decryptValue(String table, String string, RuleParser.Rule rule) {
        if (rule == null) {
            throw new RuntimeException("rule is null");
        }
        if (rule.getDecryptAlgorithm() == null) {
            throw new RuntimeException("decryptAlgorithm is null");
        }
        switch (rule.getDecryptAlgorithm()) {
            case "sm4":
                switch (getTableDecryptAlgorithm(table)) {
                    case "decrypt":
                        return sm4GCMUtils.decrypt(string, rule.getDecryptKeyAlias());
                    case "decrypt_GCM":
                        return sm4GCMUtils.decrypt_GCM(string, rule.getDecryptKeyAlias());
                    case "decrypt_ECB":
                        return sm4GCMUtils.decrypt_ECB(string, rule.getDecryptKeyAlias());
                    default:
                        throw new RuntimeException("decryptAlgorithm is not support");
                }
            default:
                throw new RuntimeException("decryptAlgorithm is not support");
        }
    }

    protected Map<String, Object> extractBeforeRow(JsonNode record) {
        return extractRow(record.get("before"));
    }

    protected Map<String, Object> extractAfterRow(JsonNode record) {
        return extractRow(record.get("after"));
    }

    private Map<String, Object> extractRow(JsonNode recordRow) {
        Map<String, Object> recordMap =
                objectMapper.convertValue(recordRow, new TypeReference<Map<String, Object>>() {});
        return recordMap != null ? recordMap : new HashMap<>();
    }
}
