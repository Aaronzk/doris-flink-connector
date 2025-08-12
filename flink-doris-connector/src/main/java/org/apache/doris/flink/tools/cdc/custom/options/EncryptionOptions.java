package org.apache.doris.flink.tools.cdc.custom.options;

import org.apache.flink.cdc.connectors.base.options.SourceOptions;
import org.apache.flink.configuration.ConfigOption;
import org.apache.flink.configuration.ConfigOptions;

/**
 * @author aaron
 * @version v1.0 @Description TODO
 * @createTime 2025/8/6 下午12:26 @Update [00] 2025/8/6 aaron 初始创建
 */
public class EncryptionOptions extends SourceOptions {
    public static final ConfigOption<Boolean> ENCRYPTION =
            ConfigOptions.key("encryption")
                    .booleanType()
                    .defaultValue(false)
                    .withDescription("是否开启数据加密");

    public static final ConfigOption<String> ENCRYPTION_RULES =
            ConfigOptions.key("encryption.rules")
                    .stringType()
                    .defaultValue("")
                    .withDescription("数据加密规则");
}
