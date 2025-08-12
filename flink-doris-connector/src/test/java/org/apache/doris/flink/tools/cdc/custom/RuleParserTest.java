package org.apache.doris.flink.tools.cdc.custom;

import java.util.Map;

/**
 * @author aaron
 * @version v1.0 @Description TODO
 * @createTime 2025/8/7 下午5:24 @Update [00] 2025/8/7 aaron 初始创建
 */
public class RuleParserTest {

    public static void main(String[] args) {
        // 测试用例
        String[] testCases = {
            // 基本加密规则
            "name=md5()",
            "email=sha256()",
            "phone=sm4(key1)",

            // 带解密规则的规则
            "password=sm4(sm4(decrypt_key),encrypt_key)",
            "credit_card=sm4(sm4(decrypt_alias),encrypt_alias)",

            // 多个规则
            "name=md5();email=sha256();phone=sm4(key1)",
            "field1=sm4(key1);field2=md5();field3=sha256()",

            // 多个带解密规则的规则组合
            "field1=sm4(sm4(dec1),enc1);field2=sm4(sm4(dec2),enc2);field3=sm4(sm4(dec3),enc3)",

            // 边界情况
            "empty=md5()",
            "spaces = md5 ( )",
            "complex=sm4(sm4(decrypt),encrypt)",
            "complex=sm3(sm4(decrypt))",
            "complex=md5(sm4(decrypt))"
        };

        for (String testCase : testCases) {
            System.out.println("测试规则: " + testCase);
            try {
                Map<String, RuleParser.Rule> rules = RuleParser.parseRules(testCase);
                System.out.println("解析结果:");
                for (Map.Entry<String, RuleParser.Rule> entry : rules.entrySet()) {
                    System.out.println("  " + entry.getValue());
                }
            } catch (Exception e) {
                System.out.println("解析失败: " + e.getMessage());
            }
            System.out.println();
        }

        // 测试错误情况
        System.out.println("=== 错误情况测试 ===");
        String[] errorCases = {
            "invalid_format",
            "field=unsupported_algorithm()",
            "field=sm4()", // sm4必须指定密钥别名
            "field=sm4(invalid_decrypt_algorithm(key))",
            "field=md5(key1,key2)" // md5不支持参数
        };

        for (String errorCase : errorCases) {
            System.out.println("测试错误规则: " + errorCase);
            try {
                Map<String, RuleParser.Rule> rules = RuleParser.parseRules(errorCase);
                System.out.println("解析结果: " + rules);
            } catch (Exception e) {
                System.out.println("预期错误: " + e.getMessage());
            }
            System.out.println();
        }
    }
}
